// Spec 464 §4. The naming issuer's private entrypoint. It keeps no state of
// its own: proofs and pointers are the authority's, records are the vault's.
import {WorkerEntrypoint} from 'cloudflare:workers';
import {nameWorker,type NameServices} from './name-worker.js';

export default class NameIssuer extends WorkerEntrypoint<NameServices> {
  override async fetch(request:Request) {
    try { return await nameWorker(this.env).fetch(request); }
    catch { return Response.json({state:'unavailable'},{status:503,headers:{'cache-control':'no-store'}}); }
  }
}
