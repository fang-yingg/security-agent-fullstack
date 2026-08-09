import { createRouter, createWebHashHistory } from 'vue-router'
import Dashboard from '@/views/Dashboard.vue'
import LogManage from '@/views/LogManage.vue'
import Decision from '@/views/Decision.vue'
import EvolveHub from '@/views/EvolveHub.vue'
import Admin from '@/views/Admin.vue'
import NotFound from '@/views/NotFound.vue'

const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: '/', name: 'Dashboard', component: Dashboard },
    { path: '/logs', name: 'LogManage', component: LogManage },
    { path: '/decision', name: 'Decision', component: Decision },
    { path: '/evolve', name: 'EvolveHub', component: EvolveHub },
    // 旧链接重定向到合并后的模型进化页面
    { path: '/dqn-visual', redirect: '/evolve' },
    { path: '/evolve-visual', redirect: '/evolve' },
    { path: '/admin', name: 'Admin', component: Admin },
    { path: '/:pathMatch(.*)*', name: 'NotFound', component: NotFound },
  ],
})

export default router
