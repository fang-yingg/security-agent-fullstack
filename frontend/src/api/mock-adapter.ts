/**
 * Mock 适配器 — 拦截 Axios 请求，mock 模式下返回模拟数据
 *
 * 工作原理：
 * 1. 通过 Axios 适配器机制拦截所有请求
 * 2. 将请求 URL 与 mockRoutes 路由表匹配
 * 3. 命中则返回 mock 数据，未命中则走真实网络请求
 *
 * 切换方式：
 * - 环境变量 VITE_USE_MOCK=true 启用 mock
 * - 代码中 import.meta.env.VITE_USE_MOCK 读取
 */

import type { AxiosInstance, AxiosResponse, InternalAxiosRequestConfig } from 'axios'
import { mockRoutes } from './mock-routes'

/** 判断是否启用 mock */
export function isMockEnabled(): boolean {
  return import.meta.env.VITE_USE_MOCK === 'true'
}

/**
 * 将 URL 与 mock 路由表匹配
 * 支持 :param 形式的路径参数
 */
function matchMockRoute(
  method: string,
  url: string,
): { handler: (typeof mockRoutes)[string]; params: Record<string, string> } | null {
  // 去掉 baseURL 前缀和 query string
  const cleanUrl = url.split('?')[0].replace(/^\/api\/v1/, '')

  for (const [routeKey, handler] of Object.entries(mockRoutes)) {
    const [routeMethod, routeUrl] = routeKey.split(':')
    if (routeMethod !== method) continue

    // 路径参数匹配: /decide/run/:attack_id → /decide/run/123
    const routeParts = routeUrl.replace(/^\/api\/v1/, '').split('/')
    const urlParts = cleanUrl.split('/')

    if (routeParts.length !== urlParts.length) continue

    const params: Record<string, string> = {}
    let matched = true

    for (let i = 0; i < routeParts.length; i++) {
      if (routeParts[i].startsWith(':')) {
        params[routeParts[i].slice(1)] = urlParts[i]
      } else if (routeParts[i] !== urlParts[i]) {
        matched = false
        break
      }
    }

    if (matched) return { handler, params }
  }

  return null
}

/**
 * 安装 mock 适配器到 Axios 实例
 * 仅当 mock 模式启用时生效
 */
export function setupMockAdapter(instance: AxiosInstance): void {
  if (!isMockEnabled()) return

  instance.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const method = (config.method || 'get').toUpperCase()
    const url = config.url || ''

    // 拼接 baseURL + url 用于匹配
    const fullUrl = config.baseURL ? `${config.baseURL}${url}` : url

    const matched = matchMockRoute(method, fullUrl)

    if (matched) {
      const body = typeof config.data === 'string' ? JSON.parse(config.data) : config.data
      const response = await matched.handler(matched.params, body)

      return {
        data: response,
        status: 200,
        statusText: 'OK',
        headers: config.headers,
        config,
      } as AxiosResponse
    }

    // 未匹配到 mock 路由，打印警告并返回 404
    console.warn(`[Mock] No mock route for ${method} ${url}, returning 404`)

    return {
      data: { code: 404, msg: `Mock route not found: ${method} ${url}` },
      status: 404,
      statusText: 'Not Found',
      headers: config.headers,
      config,
    } as AxiosResponse
  }

  console.info('[Mock] Mock 适配器已启用，所有 API 请求将返回模拟数据')
}
