// Spec 464 §2. The origin chains whose final blocks this station can prove,
// with the coin contracts a name payment passes through. Operator pins: the
// contract addresses are the ones the town's signed descriptor publishes, the
// consensus pins are read from the town's genesis and a replayed block; the
// roster digest is over the roster in address order.
// A chain that is not listed here gets `pending`, never a weaker read.
import type {Hex} from 'viem';
import {qbftChain,type Checkpoint,type QbftProfile} from './qbft-chain.js';

export interface OriginChain {
  name:string;
  qbft:ReturnType<typeof qbftChain>;
  credits:Hex;
  bridge:Hex;
}
const chain=(name:string,profile:QbftProfile,checkpoint:Checkpoint,coin:{credits:Hex;bridge:Hex}):OriginChain =>
  Object.freeze({name,qbft:qbftChain(Object.freeze(profile),Object.freeze(checkpoint)),...coin});

export const commonsCoin=Object.freeze({
  chainId:3431798,
  bridge:'0x0c14ea63d0061419792087eded352febb6281ef5' as Hex,
  desk:'0x1e871c8b530366d86beff757cf3f8d6bd468acef' as Hex,
  registry:'0x17e2e43255a0b38c8ace2b0411b248959c2240eb' as Hex,
});

export const originChains:Readonly<Record<number,OriginChain>>=Object.freeze({
  3432073:chain('fr-town-2',{
    chainId:3432073,
    genesisHash:'0xa0f4e1df34e7f3715a576d73e60f77b77d0b45b888aef8fbf52e0fe561f8901a',
    deploymentEpoch:'ep_c7b8e40c8ce63342',
    validatorSetDigest:'0xd2f33e4db7ea4ce2c4b0b93096d364b4787fc72614772938b48c7ac774d2c281',
    validatorCount:2,
    firstExcludedHeight:30000,
    maxAgeMs:300000,
  },{
    height:4984,epoch:'ep_c7b8e40c8ce63342',timestamp:1798154129,
    hash:'0xecf73c6c48685ccee8d182f94d678834a81f85a44ffede427e2cb56b2c7c5f2e',
    stateRoot:'0xaf8ed789868598d112b36686734173bdf58b731ca1b0233e2de2d4765c25eb9c',
  },{
    credits:'0x84472d04807f30d1e09c96997aa13ce24b2f8be8',
    bridge:'0x0c14ea63d0061419792087eded352febb6281ef5',
  }),
  3436996:chain('hn-town',{
    chainId:3436996,
    genesisHash:'0xb902196925e7a2470b9cb06330e2fea128dec858e939b138d9894084c9b3fe19',
    deploymentEpoch:'ep_dca0781823f96c45',
    validatorSetDigest:'0xa919e3052e296964d287a8de2dd3da643c38c3779ddab540a099c5456b2103da',
    validatorCount:2,
    firstExcludedHeight:30000,
    maxAgeMs:300000,
  },{
    height:9010,epoch:'ep_dca0781823f96c45',timestamp:1798485006,
    hash:'0xee7d4171b8f0f4b16cfbadfed52bbf8537f13c23975b1c665a4cb42b6a8e4d5e',
    stateRoot:'0x9045cc5bcb0a3f6948cbffc19207550e61b95fcf71a26e9fcd1f60025b30b875',
  },{
    credits:'0x84472d04807f30d1e09c96997aa13ce24b2f8be8',
    bridge:'0x0c14ea63d0061419792087eded352febb6281ef5',
  }),
});
