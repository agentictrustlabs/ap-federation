// Cloudflare service-binding handlers. Keep these workers private (no routes,
// workers.dev or preview URLs). Never forward headers, query strings or errors.
import type { IssuerConfig, EmailIssuerConfig, NameIssuerConfig } from './contracts.js';
import { createFederatedIssuers } from './issuers.js';
import { verifyEmailReceipt, type ReceiptBinding, type ReceiptPin } from './receipt.js';

function requireFields(value:unknown, fields:string): asserts value is Record<string,unknown> {
  const keys = fields.split(' ');
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== keys.length ||
      !keys.every(key=>Object.hasOwn(value,key))) throw Error('invalid_request');
}
function text(value:unknown) {
  if (typeof value !== 'string') throw Error('invalid_request');
  return value;
}
function privateBinding(run:(path:string, input:unknown)=>Promise<unknown>) {
  return {
    async fetch(request:Request):Promise<Response> {
      const headers = {'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
      try {
        const url = new URL(request.url);
        if (request.method !== 'POST' || !request.body || request.url !== 'https://issuers.internal' + url.pathname ||
            request.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() !== 'application/json')
          throw Error('invalid_request');
        const reader = request.body.getReader();
        const decoder = new TextDecoder('utf-8',{fatal:true});
        let length = 0, body = '';
        while (true) {
          const {done,value} = await reader.read();
          if (done) break;
          length += value.length;
          if (length > 64 * 1024) { await reader.cancel(); throw Error('oversized'); }
          body += decoder.decode(value,{stream:true});
        }
        const input = JSON.parse(body + decoder.decode());
        return Response.json(await run(url.pathname,input),{headers});
      } catch { return Response.json({state:'refused'},{status:403,headers}); }
    },
  };
}

/** Only the authenticated private service agent can call this entrypoint. */
export function createIssuerBinding<Proof>(config: IssuerConfig<Proof> | EmailIssuerConfig<Proof> | NameIssuerConfig<Proof>) {
  const service = createFederatedIssuers(config);
  return privateBinding(async (path,input)=>{
    switch (path) {
      case '/send':
        requireFields(input,'proof');
        return service.send(input.proof as Proof);
      case '/confirm':
        requireFields(input,'proof challenge code');
        return service.confirm(input.proof as Proof,text(input.challenge),text(input.code));
      case '/resume':
        requireFields(input,'proof challenge');
        return service.resume(input.proof as Proof,text(input.challenge));
      case '/registered':
        requireFields(input,'proof operationId');
        return service.registered(input.proof as Proof,text(input.operationId));
      case '/member':
        requireFields(input,'proof');
        return service.member(input.proof as Proof);
      case '/receipt':
        requireFields(input,'proof receiptRef');
        return {receipt:await service.receipt(input.proof as Proof,text(input.receiptRef))};
      case '/offer':
        requireFields(input,'proof offerRef');
        return service.offer(input.proof as Proof,text(input.offerRef));
      default: throw Error('invalid_request');
    }
  });
}

/** Restrict the private surface as well as the operator capabilities. */
export function createEmailIssuerBinding<Proof>(config:EmailIssuerConfig<Proof>) {
  const service = createIssuerBinding(config);
  return {
    fetch(request:Request): Promise<Response> {
      const path = new URL(request.url).pathname;
      if (path === '/registered' || path === '/member') return Promise.resolve(
        Response.json({state:'refused'}, {status:403,headers:{'Cache-Control':'no-store'}}));
      return service.fetch(request);
    },
  };
}

/** Spec 464 §4. A naming station serves `/registered` and `/offer` only, and
 * `/member` for its second type (spec 465 §4). */
export function createNameIssuerBinding<Proof>(config:NameIssuerConfig<Proof>) {
  const service = createIssuerBinding(config);
  return {
    fetch(request:Request): Promise<Response> {
      const path = new URL(request.url).pathname;
      if (path !== '/registered' && path !== '/member' && path !== '/offer') return Promise.resolve(
        Response.json({state:'refused'}, {status:403,headers:{'Cache-Control':'no-store'}}));
      return service.fetch(request);
    },
  };
}

/** Install separately on the holder side using that estate's independent
 * service pin. This binding has no access to the issuer vault or signer. */
export function createConnectReceiptBinding(pin:ReceiptPin, now:()=>number=Date.now) {
  const trusted = structuredClone(pin);
  return privateBinding(async (path,input)=>{
    if (path !== '/verify-receipt') throw Error('invalid_request');
    requireFields(input,'jwt expected');
    requireFields(input.expected,'holder audience receiptRef offerRef request estate origin mailboxVersion challenge');
    await verifyEmailReceipt(text(input.jwt),trusted,input.expected as unknown as ReceiptBinding,now());
    return {verified:true};
  });
}
