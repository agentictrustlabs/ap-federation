import { describe,expect,it } from 'vitest';
import worker from '../src/index';
import { isPublicRoute } from '../src/http-signature';
import { createTrqpBinding, type TrqpBinding, type TrustQuery } from '../src/trqp';

const digest = '0x'+'1'.repeat(64);
const query = {entity_id:'0x'+'2'.repeat(64),authority_id:digest,action:'govern',resource:'0x'+'3'.repeat(64)};
const at='2026-12-22T00:00:00Z';
function recognized(value:TrustQuery) {
  return {...value,recognized:true,time_evaluated:at,time_requested:at,message:'private details',
    context:{'ap:decision':'recognized','ap:reason':'direct','ap:trqpVersion':'ToIP TRQP v2.0',
      'ap:policy':digest,'ap:freshUntil':'2026-12-22T00:01:00Z'}};
}
function post(body:unknown,binding?:TrqpBinding,path='recognition') {
  return worker.fetch(new Request('https://door.example.invalid/trqp/'+path,{
    method:'POST',headers:{'content-type':'application/json',authorization:'secret'},body:JSON.stringify(body),
  }),{TRQP:binding} as Parameters<typeof worker.fetch>[1]);
}
describe('read-only public trust queries',()=>{
  it('keeps the signature gate on every neighboring path and method',async()=>{
    for (const kind of ['recognition','authorization']) {
      expect(isPublicRoute('POST','/trqp/'+kind)).toBe(true);
      expect(isPublicRoute('PUT','/trqp/'+kind)).toBe(false);
      expect(isPublicRoute('POST','/trqp/'+kind+'/other')).toBe(false);
      expect((await post(query,undefined,kind)).status).toBe(503);
    }
    expect((await post(query,undefined,'recognition/other')).status).toBe(503);
  });
  it('isolates the operator reader and exposes no caller-supplied policy, service headers or diagnostics',async()=>{
    let seen:Pick<Request,'url'|'headers'|'json'>|undefined;
    const reader=createTrqpBinding({
      answerTrqp:async()=>{throw Error('wrong reader');},
      answerTrqpRecognition:recognized,
    },{authorization:async()=>null,recognition:async()=>null});
    const res=await post({...query,statusOrigins:{private:true},context:{endpoint:'https://untrusted.example'}},{
      fetch(req){seen=req.clone();return reader.fetch(req);},
    });
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(seen?.url).toBe('https://trqp.internal/trqp/recognition');
    expect(seen?.headers.has('authorization')).toBe(false);
    expect(await seen?.json()).toEqual({...query,context:{}});
    expect(await res.json()).toMatchObject({recognized:true,message:'recognized: direct'});
  });
  it('refuses oversized, non-string or ambiguous queries before reader access',async()=>{
    for(const body of [{...query,context:[]},{...query,entity_id:[query.entity_id]},
        {...query,resource:'a'.repeat(9000)},{...query,context:{time:'2026-02-31T00:00:00Z'}}])
      expect((await post(body)).status).toBe(400);
    expect((await post(query,undefined,'recognition?root=other')).status).toBe(400);
  });
  it('never promotes an unavailable, contradictory or mismatched private response',async()=>{
    const good=recognized(query);
    for(const response of [
      Response.redirect('https://untrusted.example'), Response.json({...good,resource:digest}),
      Response.json({...good,recognized:false}), Response.json({...good,context:{...good.context,'ap:policy':null}}),
      Response.json({...good,context:{...good.context,'ap:freshUntil':at}}),
    ]) expect((await post(query,{fetch:async()=>response})).status).toBe(503);
    const result=await post(query,{fetch:async()=>{ throw Error('private backend'); }});
    expect(await result.json()).toEqual({error:'trust_unavailable'});
  });
});
