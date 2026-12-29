export async function onRequest(context) {
  const url = new URL(context.request.url);
  if (context.env && context.env.API && typeof context.env.API.fetch === 'function') {
    return context.env.API.fetch(context.request);
  }
  const targetUrl = `https://mimicflow-secure-api.dvroshan2007.workers.dev${url.pathname}${url.search}`;
  const proxied = new Request(targetUrl, context.request);
  return fetch(proxied);
}
