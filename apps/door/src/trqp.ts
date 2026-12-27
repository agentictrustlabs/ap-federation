// Spec 461 §4.4 and 462 §4.1. This surface returns public trust evidence.
// Nothing here reads a person's vault, authorizes a disclosure, admits a
// caller, charges a fee or writes a receipt.
export interface TrqpBinding { fetch(request: Request): Promise<Response> }
export interface TrustQuery {
  entity_id: string;
  authority_id: string;
  action: string;
  resource: string;
  context?: { time?: string; locator?: string };
}
type Kind = 'authorization' | 'recognition';
const authority = 'https://trqp.internal';
const fields = ['entity_id','authority_id','action','resource'] as const;
const record = (v:unknown):v is Record<string,unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const token = (v:unknown):v is string => typeof v === 'string' && /^[^\s\x00-\x1f\x7f]{1,2048}$/.test(v);
const hash = (v:unknown):v is string => typeof v==='string' && /^0x[0-9a-f]{64}$/i.test(v);
const timestamp = (v:unknown):v is string => typeof v==='string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z$/.test(v) &&
  Number.isFinite(Date.parse(v)) && new Date(v).toISOString().slice(0,19) === v.slice(0,19);
const ok = (data:unknown,status=200) => Response.json(data,{status,headers:{
  'cache-control':'no-store', 'access-control-allow-origin':'*', 'x-content-type-options':'nosniff',
}});
const unavailable = () => ok({error:'trust_unavailable'},503);

async function json(message:Request|Response,limit:number) {
  if (!message.body || message.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() !== 'application/json')
    throw Error('invalid_input');
  const decoder = new TextDecoder('utf-8',{fatal:true});
  const reader = message.body.getReader();
  let size = 0, body = '';
  while (true) {
    const {done,value} = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) { await reader.cancel(); throw Error('too_large'); }
    body += decoder.decode(value,{stream:true});
  }
  return JSON.parse(body + decoder.decode()) as unknown;
}

async function parse(req:Request,kind:Kind):Promise<TrustQuery> {
  const url = new URL(req.url);
  if (req.method!=='POST' || url.pathname!=='/trqp/'+kind || url.search) throw Error('invalid_route');
  const data = await json(req,8192);
  if (!record(data) || !fields.every(k=>token(data[k]))) throw Error('invalid_query');
  const query:TrustQuery = { entity_id:data.entity_id as string, authority_id:data.authority_id as string,
    action:data.action as string, resource:data.resource as string };
  // Never forward caller-supplied policy, origins, timestamps for the service
  // clock or arbitrary extensions to a trusted backend.
  if (data.context !== undefined) {
    if (!record(data.context)) throw Error('invalid_context');
    const {time,locator} = data.context;
    if ((time!==undefined && !timestamp(time)) || (locator!==undefined && !token(locator))) throw Error('invalid_context');
    query.context = {time,locator};
  }
  return query;
}

function project(kind:Kind,query:TrustQuery,value:unknown) {
  if (!record(value) || !fields.every(k=>value[k]===query[k]) ||
      !timestamp(value.time_requested) || !timestamp(value.time_evaluated) || !record(value.context)) return unavailable();
  const ctx = value.context;
  const version = ctx['ap:trqpVersion'];
  const decision = ctx['ap:decision'];
  const reason = ctx['ap:reason'];
  if (version !== 'ToIP TRQP v2.0' || typeof decision !== 'string' ||
      (reason !== undefined && (typeof reason !== 'string' || !/^[a-z0-9_]{1,80}$/.test(reason)))) return unavailable();
  const context = { 'ap:trqpVersion':version, 'ap:decision':decision, 'ap:reason':reason };
  const base = { ...query, time_requested:value.time_requested, time_evaluated:value.time_evaluated,
    message: reason ? decision + ': ' + reason : decision };
  if (kind==='recognition') {
    const policy=ctx['ap:policy'], fresh=ctx['ap:freshUntil'];
    if (!['recognized','unrecognized','indeterminate'].includes(decision) || value.recognized!==(decision==='recognized') ||
        (policy!==undefined && !hash(policy)) || (fresh!==undefined && !timestamp(fresh)) ||
        (value.recognized && (query.action!=='govern' || !hash(policy) || reason!=='direct' ||
          !timestamp(fresh) || Date.parse(fresh)<=Date.parse(value.time_evaluated)))) return unavailable();
    return ok({...base,recognized:value.recognized,context:{...context,'ap:policy':policy,'ap:freshUntil':fresh}});
  }
  const path=ctx['ap:path'], root=ctx['ap:root'];
  // Public callers may omit the AP locator. A successful response still
  // carries a pointer which must exactly match the first verified link.
  const locator=query.context?.locator ?? (value.authorized===true && token(ctx.locator) ? ctx.locator : undefined);
  if (!['accredited','not_accredited','indeterminate'].includes(decision) || value.authorized!==(decision==='accredited') ||
      !Array.isArray(path) || path.length>32 ||
      !path.every(link=>record(link) && hash(link.uid) && hash(link.digest) && Number.isSafeInteger(link.chainId) &&
        token(link.subject) && token(link.accreditor) && record(link.scope) && record(link.governanceFramework)) ||
      (root!==undefined && (!record(root) || !hash(root.digest) || !token(root.issuer))) ||
      (value.authorized && (query.action!=='attest' || reason!==undefined || !record(root) ||
        String(root.digest).toLowerCase()!==query.authority_id.toLowerCase() || !path.length ||
        locator?.toLowerCase()!=='eip155:'+path[0].chainId+':'+path[0].uid.toLowerCase()))) return unavailable();
  return ok({...base,authorized:value.authorized,context:{...query.context,locator,...context,'ap:path':path,'ap:root':root}});
}

/** Door route. The resolver is always a private Worker binding. No URL,
 * credentials, signatures or headers from the public request are forwarded. */
export async function trqpRoute(req:Request,kind:Kind,binding?:TrqpBinding) {
  let query:TrustQuery;
  try { query=await parse(req,kind); } catch { return ok({error:'invalid_query'},400); }
  if (!binding) return unavailable();
  try {
    const result=await binding.fetch(new Request(authority+'/trqp/'+kind,{
      method:'POST',redirect:'manual',headers:{'content-type':'application/json'},body:JSON.stringify(query),
    }));
    if(result.status!==200 || result.redirected) return unavailable();
    return project(kind,query,await json(result,128*1024));
  } catch { return unavailable(); }
}

/** Install in the private reader. Bind the published Core functions to
 * operator-owned roots, chain/status readers and independent policy pins. */
export function createTrqpBinding<Authorization,Recognition>(
  core:{
    answerTrqp(query:TrustQuery,deps:Authorization):Promise<unknown>;
    answerTrqpRecognition(query:TrustQuery,trust:Recognition|null,now:number):unknown;
  },
  readers:{
    authorization():Promise<Authorization>;
    recognition():Promise<Recognition|null>;
    now?:()=>number;
    /** An exact-tuple hint from a pinned local projection. Do not dereference
     * the input or discover a root, policy, URL or chain from this index. */
    locate?(tuple:Omit<TrustQuery,'context'>):Promise<string|null>;
  },
):TrqpBinding {
  return {
    async fetch(req) {
      const kind=req.url===authority+'/trqp/authorization'?'authorization':
        req.url===authority+'/trqp/recognition'?'recognition':null;
      if (!kind) return ok({error:'invalid_route'},404);
      let query:TrustQuery;
      try { query=await parse(req,kind); } catch { return ok({error:'invalid_query'},400); }
      try {
        if (kind==='authorization' && readers.locate && query.action==='attest' &&
            hash(query.authority_id) && query.context?.locator===undefined) {
          const {entity_id,authority_id,action,resource}=query;
          const locator=await readers.locate({entity_id,authority_id,action,resource});
          if (locator!==null) {
            const parts=typeof locator==='string' && /^eip155:([1-9][0-9]{0,15}):0x[0-9a-f]{64}$/i.exec(locator);
            if (!parts || !Number.isSafeInteger(Number(parts[1]))) return unavailable();
            query={...query,context:{...query.context,locator}};
          }
        }
        const result=kind==='authorization' ? await core.answerTrqp(query,await readers.authorization()) :
          core.answerTrqpRecognition(query,await readers.recognition(),readers.now?.() ?? Math.floor(Date.now()/1000));
        return project(kind,query,result);
      } catch { return unavailable(); }
    },
  };
}
