import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {gunzipSync} from 'node:zlib';
import {expect,it} from 'vitest';
import {checkGenesis,checkpoint,profile,successor,type Checkpoint} from '../src/commons-qbft.js';

// Offline replay of the exact operator archive behind the release checkpoint.
// Framing contains the initial target and the final inclusive height.
const archive=process.env.AP_COMMONS_ARCHIVE;
it.runIf(archive)('replays all 9,084 validator seals and every parent from Commons genesis',async()=>{
  const bytes=readFileSync(archive!);
  expect(createHash('sha256').update(bytes).digest('hex')).toBe('3ef4e469764ff579d0b7281b46454d7e2214dd152863c29c7683b871a6332cfb');
  const lines=gunzipSync(bytes,{maxOutputLength:16*1024*1024}).toString().trim().split('\n');
  expect(JSON.parse(lines.shift()!)).toEqual({chainId:profile.chainId,initialHeight:4538});
  expect(JSON.parse(lines.pop()!)).toEqual({through:checkpoint.height});
  const genesis=JSON.parse(lines.shift()!);
  const validators=checkGenesis(genesis);
  let head:Checkpoint={height:0,hash:genesis.hash,stateRoot:genesis.stateRoot,timestamp:0,epoch:profile.deploymentEpoch};
  for(const line of lines)head=await successor(head,JSON.parse(line),validators,checkpoint.timestamp);
  expect(head).toEqual(checkpoint);
},180_000);
