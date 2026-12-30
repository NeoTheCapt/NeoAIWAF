import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  turbopack: { root: process.cwd() },
  allowedDevOrigins: ['*.dev.coze.site'],
  images: {
    // 控制台不需要服务端图片代理。即使后续启用优化，也不允许远程取图或跟随重定向。
    unoptimized: true,
    remotePatterns: [],
    maximumRedirects: 0,
    dangerouslyAllowLocalIP: false,
    dangerouslyAllowSVG: false,
  },
};

export default nextConfig;
