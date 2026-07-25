import { createServer } from 'http';
import { parse } from 'url';
import next from 'next';
import { startGatewayServer } from '@/lib/gateway/server';
import { startDemoShopServer } from '@/lib/demo-shop/server';

const dev = process.env.COZE_PROJECT_ENV !== 'PROD';
const hostname = process.env.HOSTNAME || 'localhost';
const port = parseInt(process.env.PORT || '5000', 10);

// Create Next.js app（管理后台控制台，独立入口）
const app = next({ dev, hostname, port });
const handle = app.getRequestHandler();

app.prepare().then(() => {
  const server = createServer(async (req, res) => {
    try {
      const parsedUrl = parse(req.url!, true);
      await handle(req, res, parsedUrl);
    } catch (err) {
      console.error('Error occurred handling', req.url, err);
      res.statusCode = 500;
      res.end('Internal server error');
    }
  });
  server.once('error', err => {
    console.error(err);
    process.exit(1);
  });
  server.listen(port, () => {
    console.log(
      `> Server listening at http://${hostname}:${port} as ${
        dev ? 'development' : process.env.COZE_PROJECT_ENV
      }`,
    );
  });

  // 独立 WAF 反向代理网关（业务流量入口，按 Host 域名 / slug 路由）
  startGatewayServer();

  // 独立演示业务站点（WAF 下游上游应用）
  startDemoShopServer();
});
