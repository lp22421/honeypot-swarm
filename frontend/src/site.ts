import { ref } from 'vue'
import { api } from './api/client'

export const siteName = ref('蜜罐多Agent协作平台')

/** 从后端读取站点名（公开接口），显示在侧栏、登录页与标签页标题。 */
export async function loadSite() {
  try {
    const s = await api.site()
    if (s.site_name) {
      siteName.value = s.site_name
      document.title = s.site_name
    }
  } catch {
    /* 忽略：接口不可用时使用默认名 */
  }
}
