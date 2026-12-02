// The verifier Container class is not exercised by these PoCs; `cloudflare:workers` does not exist under Node.
export class Container<T = unknown> { env!: T; envVars: Record<string, string> = {}; async fetch(_r: Request): Promise<Response> { return new Response('stub', { status: 501 }); } }
