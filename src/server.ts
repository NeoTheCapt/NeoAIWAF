import { createServer } from 'http';
import { readFileSync, existsSync } from 'fs';
import next from 'next';
import { startGatewayServer, type GatewayStartOptions } from '@/lib/gateway/server';
import { startDemoShopServer } from '@/lib/demo-shop/server';

const dev = process.env.COZE_PROJECT_ENV !== 'PROD';
const hostname = process.env.HOSTNAME || 'localhost';
const port = parseInt(process.env.PORT || '5000', 10);

/** 从环境变量加载 TLS 证书材料（容器部署 443 端口；未配置则仅 HTTP） */
function loadGatewayTls(): GatewayStartOptions['tls'] | undefined {
  if (process.env.WAF_TLS_ENABLED !== 'true') return undefined;
  const certFile = process.env.WAF_TLS_CERT_FILE || '/etc/neoaiwaf/tls/tls.crt';
  const keyFile = process.env.WAF_TLS_KEY_FILE || '/etc/neoaiwaf/tls/tls.key';
  const caFile = process.env.WAF_TLS_CA_FILE;
  if (!existsSync(certFile) || !existsSync(keyFile)) {
    console.warn(`[waf-gateway] WAF_TLS_ENABLED=true 但证书文件缺失（${certFile}/${keyFile}），跳过 HTTPS 监听`);
    return undefined;
  }
  return {
    cert: readFileSync(certFile),
    key: readFileSync(keyFile),
    ca: caFile && existsSync(caFile) ? readFileSync(caFile) : undefined,
  };
}

// Create Next.js app（管理后台控制台，独立入口）
const app = next({ dev, hostname, port });
const handle = app.getRequestHandler();

app.prepare().then(() => {
  const server = createServer(async (req, res) => {
    try {
      await handle(req, res);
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

  // 独立 WAF 反向代理网关（业务流量入口，按 Host 域名 / slug 路由；HTTP + 可选 HTTPS 双栈）
  startGatewayServer(undefined, {
    tls: loadGatewayTls(),
    tlsPort: process.env.WAF_GATEWAY_TLS_PORT ? Number(process.env.WAF_GATEWAY_TLS_PORT) : undefined,
    redirectHttp: process.env.WAF_TLS_REDIRECT_HTTP === 'true',
  });

  // 独立演示业务站点（WAF 下游上游应用，WAF_DEMO_ENABLED=false 可关闭）
  if (process.env.WAF_DEMO_ENABLED !== 'false') {
    startDemoShopServer();
  }

  // DEV 环境测试账号种子（函数内部强校验 COZE_PROJECT_ENV === 'DEV'，生产环境为 no-op）
  if (process.env.COZE_PROJECT_ENV === 'DEV') {
    void import('@/lib/auth/dev-seed').then(m => m.seedDevTestAccounts()).catch(err => {
      console.warn('[dev-seed] 测试账号种子执行失败:', err instanceof Error ? err.message : err);
    });
  }
});
