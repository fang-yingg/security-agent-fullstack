import { computed, ref, watch } from 'vue'
import type { Ref } from 'vue'

import type { LogItem } from '@/api'

interface LogFilters {
  eventType: string
  riskLevel: string
  search: string
}

export function useLogTable(logs: Ref<LogItem[]>) {
  const filters = ref<LogFilters>({ eventType: 'all', riskLevel: 'all', search: '' })
  const currentPage = ref(1)
  const pageSize = 10
  const filteredLogs = computed(() => logs.value.filter((log) => {
    if (filters.value.eventType !== 'all' && log.event_type !== filters.value.eventType) return false
    if (filters.value.riskLevel !== 'all' && log.level !== filters.value.riskLevel) return false
    const query = filters.value.search.trim().toLowerCase()
    return !query
      || log.src_ip.toLowerCase().includes(query)
      || log.dst_ip.toLowerCase().includes(query)
  }))
  const totalPages = computed(() => Math.max(1, Math.ceil(filteredLogs.value.length / pageSize)))
  const pagedLogs = computed(() => {
    const start = (currentPage.value - 1) * pageSize
    return filteredLogs.value.slice(start, start + pageSize)
  })
  const pageList = computed<(number | string)[]>(() => {
    const total = totalPages.value
    const current = currentPage.value
    if (total <= 7) return Array.from({ length: total }, (_, index) => index + 1)
    if (current <= 3) return [1, 2, 3, '...', total]
    if (current >= total - 2) return [1, '...', total - 2, total - 1, total]
    return [1, '...', current - 1, current, current + 1, '...', total]
  })

  function goPage(page: number): void {
    if (page >= 1 && page <= totalPages.value) currentPage.value = page
  }

  watch(filters, () => { currentPage.value = 1 }, { deep: true })
  return { filters, filteredLogs, currentPage, totalPages, pagedLogs, pageList, goPage }
}
