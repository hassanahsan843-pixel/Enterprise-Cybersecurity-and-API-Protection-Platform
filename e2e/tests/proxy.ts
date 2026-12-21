import net from "node:net";

// 127.0.0.1:18000 and :18081 are where the browser expects the dashboard and
// the identity provider, as on the developer's machine. Keycloak sends the
// browser to those addresses, so they must work in here too.
const ROUTES: [number, string, number][] = [
  [18000, "control-plane", 8000],
  [18081, "keycloak", 8443],
];

export default async function proxy() {
  const servers = await Promise.all(
    ROUTES.map(
      ([port, host, target]) =>
        new Promise<net.Server>((resolve, reject) => {
          const server = net.createServer((client) => {
            const upstream = net.connect(target, host);
            client.pipe(upstream).pipe(client);
            const close = () => { client.destroy(); upstream.destroy(); };
            client.on("error", close);
            upstream.on("error", close);
          });
          server.once("error", reject);
          server.listen(port, "127.0.0.1", () => resolve(server));
        }),
    ),
  );
  return async () => { await Promise.all(servers.map((s) => new Promise((r) => s.close(r)))); };
}
