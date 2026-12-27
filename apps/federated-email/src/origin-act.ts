// Spec 464 §2. The binding between an origin Smart Agent and the Commons owner
// of a name is the agent's own act: it sent the estate payment on its chain,
// and that payment's bridge message is the one the Commons desk claimed from.
// Every pinned address and chain id comes from the operator. A holder supplies
// coordinates only, and each is checked against the chain at a final block.
import {decodeEventLog,parseAbi,type Hex,type PublicClient} from 'viem';

export interface OriginAct {
  originChainId:number; credits:Hex; bridge:Hex; originTx:Hex; originBlockNumber:bigint;
  originBlockHash:Hex; paidLogIndex:number; message:Hex;
}
export interface OriginActPins {
  commons:{chainId:number; bridge:Hex; desk:Hex; registry:Hex};
  /** One entry per origin chain whose final blocks this station can prove. */
  origins:Readonly<Record<number,{credits:Hex; bridge:Hex}>>;
}
type Reader = Pick<PublicClient,'getChainId'|'getBlock'|'getTransactionReceipt'|'readContract'>;
interface Final { number:bigint; hash:Hex }

export const originActAbi = parseAbi([
  'event Paid(bytes32 indexed estate, bytes32 indexed rule, address indexed person, uint64 chainId, address service, bytes32 kind, uint256 amount, bytes32 message)',
  'event MessageReceived(bytes32 indexed hash, uint64 indexed srcChain, address indexed to, uint256 amount)',
  'event NameClaimedFrom(uint64 indexed srcChain, address indexed payer, bytes32 indexed node, string label, uint256 price)',
  'function sent(bytes32) view returns (bool)',
]);
const same = (a:string,b:string) => a.toLowerCase() === b.toLowerCase();
const address = (s:unknown):s is Hex => typeof s === 'string' && /^0x[0-9a-fA-F]{40}$/.test(s) && !/^0x0+$/.test(s);
const hash = (s:unknown):s is Hex => typeof s === 'string' && /^0x[0-9a-f]{64}$/.test(s) && !/^0x0+$/.test(s);

export async function verifyOriginAct(input:{
  evidence:OriginAct;
  registration:{chainId:number; registry:Hex; transactionHash:Hex; blockNumber:bigint; blockHash:Hex; logIndex:number; name:string};
  subject:{chainId:number; account:Hex};
  owner:{chainId:number; account:Hex};
  pins:OriginActPins;
  commons:Reader; origin:Reader;
  commonsFinal:Final; originFinal:Final;
  digest(value:object):Hex;
}):Promise<Hex|null> {
  try {
    const e = {...input.evidence}, reg = {...input.registration};
    const {pins,subject,owner,commonsFinal,originFinal} = input;
    const route = Object.hasOwn(pins.origins,e.originChainId) ? pins.origins[e.originChainId] : undefined;
    if (!route || !address(route.credits) || !address(route.bridge) || !same(route.credits,e.credits) || !same(route.bridge,e.bridge) ||
        e.originChainId === pins.commons.chainId || subject.chainId !== e.originChainId ||
        owner.chainId !== pins.commons.chainId || reg.chainId !== pins.commons.chainId || !same(reg.registry,pins.commons.registry) ||
        !address(subject.account) || !same(subject.account,owner.account) ||
        !hash(e.originTx) || !hash(e.originBlockHash) || !hash(e.message) || typeof e.originBlockNumber !== 'bigint' ||
        e.originBlockNumber < 1n || !Number.isSafeInteger(e.paidLogIndex) || e.paidLogIndex < 0 ||
        !hash(commonsFinal.hash) || !hash(originFinal.hash) ||
        originFinal.number < e.originBlockNumber || commonsFinal.number < reg.blockNumber) return null;

    // The origin chain: the subject itself sent the payment for this message.
    if (await input.origin.getChainId() !== e.originChainId) return null;
    const [paid,block,tip,sent] = await Promise.all([
      input.origin.getTransactionReceipt({hash:e.originTx}),
      input.origin.getBlock({blockNumber:e.originBlockNumber}),
      input.origin.getBlock({blockNumber:originFinal.number}),
      input.origin.readContract({address:route.bridge,abi:originActAbi,functionName:'sent',args:[e.message],blockNumber:originFinal.number}),
    ]);
    if (paid.status !== 'success' || paid.blockNumber !== e.originBlockNumber || paid.blockHash !== e.originBlockHash ||
        paid.transactionHash !== e.originTx || block.hash !== e.originBlockHash || tip.hash !== originFinal.hash || sent !== true) return null;
    const paidLogs = paid.logs.filter(l => l.logIndex === e.paidLogIndex);
    const paidLog = paidLogs[0];
    if (paidLogs.length !== 1 || !paidLog || paidLog.removed || !same(paidLog.address,route.credits)) return null;
    const pay = decodeEventLog({abi:originActAbi,topics:paidLog.topics,data:paidLog.data,strict:true});
    if (pay.eventName !== 'Paid' || !same(pay.args.person,subject.account) || pay.args.chainId !== BigInt(pins.commons.chainId) ||
        !same(pay.args.service,pins.commons.desk) || pay.args.message !== e.message) return null;
    // One payment in this transaction carries this message. A second Paid for
    // the same message cannot exist: the bridge hashes a nonce into each.

    // Commons: the registration transaction received exactly this message and
    // the desk claimed exactly this node from it.
    if (await input.commons.getChainId() !== pins.commons.chainId) return null;
    const [claim,commonsTip] = await Promise.all([
      input.commons.getTransactionReceipt({hash:reg.transactionHash}),
      input.commons.getBlock({blockNumber:commonsFinal.number}),
    ]);
    if (claim.status !== 'success' || claim.blockNumber !== reg.blockNumber || claim.blockHash !== reg.blockHash ||
        commonsTip.hash !== commonsFinal.hash) return null;
    const registered = claim.logs.filter(l => l.logIndex === reg.logIndex && same(l.address,pins.commons.registry));
    const node = registered[0]?.topics[1];
    if (registered.length !== 1 || !hash(node)) return null;
    const decode = (l:(typeof claim.logs)[number]) => {
      try { return decodeEventLog({abi:originActAbi,topics:l.topics,data:l.data,strict:true}); } catch { return null; }
    };
    const received = claim.logs.filter(l => same(l.address,pins.commons.bridge)).map(decode).filter(x => x?.eventName === 'MessageReceived');
    const claimed = claim.logs.filter(l => same(l.address,pins.commons.desk)).map(decode).filter(x => x?.eventName === 'NameClaimedFrom');
    const r = received[0], c = claimed[0];
    // Exactly one of each, so the message and the node belong to one claim.
    if (received.length !== 1 || claimed.length !== 1 || r?.eventName !== 'MessageReceived' || c?.eventName !== 'NameClaimedFrom' ||
        r.args.hash !== e.message || r.args.srcChain !== BigInt(e.originChainId) || !same(r.args.to,pins.commons.desk) ||
        c.args.srcChain !== BigInt(e.originChainId) || c.args.node !== node || c.args.label !== reg.name.split('.')[0]) return null;

    return input.digest({type:'origin-act-v1', subject:{chainId:subject.chainId,account:subject.account.toLowerCase()},
      origin:{chainId:e.originChainId, credits:route.credits.toLowerCase(), bridge:route.bridge.toLowerCase(),
        transactionHash:e.originTx, blockHash:e.originBlockHash, paidLogIndex:e.paidLogIndex, message:e.message,
        final:{number:originFinal.number.toString(),hash:originFinal.hash}},
      commons:{chainId:pins.commons.chainId, transactionHash:reg.transactionHash, logIndex:reg.logIndex, node,
        final:{number:commonsFinal.number.toString(),hash:commonsFinal.hash}}});
  } catch { return null; }
}
