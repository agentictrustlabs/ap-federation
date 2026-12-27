export const unavailable = () => Response.json({state:'unavailable'}, {status:503,headers:{'Cache-Control':'no-store'}});

export default {
  async fetch(request:Request,env:{CHALLENGES:DurableObjectNamespace}) {
    try {
      const id=env.CHALLENGES.idFromName('email-verification-v1');
      return await env.CHALLENGES.get(id).fetch(request);
    } catch {return unavailable();}
  },
};
