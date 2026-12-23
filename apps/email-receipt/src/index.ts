// The estate controls this pin independently. This worker never receives
// the issuer's caller tokens, signing authority, or delivery capabilities.
import { createConnectReceiptBinding, type ReceiptPin } from '@ap-federation/federated-email';

export default {
  async fetch(request:Request, env:{EMAIL_RECEIPT_PIN:string}):Promise<Response> {
    try {
      const pin:ReceiptPin = JSON.parse(env.EMAIL_RECEIPT_PIN);
      if (Object.keys(pin).sort().join(' ') !== 'did kid publicKeyJwk' ||
          Object.keys(pin.publicKeyJwk).sort().join(' ') !== 'crv kty x y') throw Error('invalid_pin');
      return await createConnectReceiptBinding(pin).fetch(request);
    } catch {
      return Response.json({state:'unavailable'}, {status:503,headers:{'Cache-Control':'no-store'}});
    }
  },
};
