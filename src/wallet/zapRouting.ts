// NIP-CZ Sending: recipient 10522 relays, else NIP-65 read relays.
// Read 10522 at the recipient's advertised write relays as well as discovery.
import { KIND_CASH_ZAP_INFO, parseCashZapInfo, type NostrEvent } from '../core/index.js'
import { readEvents } from '../client/index.js'
import type { Ctx } from './context.js'

function newest(events: NostrEvent[], pubkey: string, kind: number) {
  return events.filter(e => e.kind === kind && e.pubkey === pubkey)
    // oxlint-disable-next-line unicorn/no-array-sort -- sorts the fresh array filter returned
    .sort((a, b) => b.created_at - a.created_at || a.id.localeCompare(b.id))[0]
}

export async function zapRouting(ctx: Ctx, pubkey: string, discovery: readonly string[]) {
  const lists = await readEvents(ctx.deps.relays, discovery, { kinds: [10002, KIND_CASH_ZAP_INFO], authors: [pubkey] }, 2500)
  const list = newest(lists, pubkey, 10002)
  const urls = (direction: 'read' | 'write') => (list?.tags ?? [])
    .filter(t => t[0] === 'r' && (t[2] === undefined || t[2] === direction) && /^wss?:\/\/\S+$/.test(t[1] ?? ''))
    .map(t => t[1]!)
  const otherWrites = [...new Set(urls('write'))].filter(url => !discovery.includes(url))
  const prefs = otherWrites.length ? await readEvents(ctx.deps.relays, otherWrites, { kinds: [KIND_CASH_ZAP_INFO], authors: [pubkey] }, 2500) : []
  const latest = newest([...lists, ...prefs], pubkey, KIND_CASH_ZAP_INFO)
  const info = latest && parseCashZapInfo(latest)
  const advertised = info?.relays.filter(url => /^wss?:\/\/\S+$/.test(url)) ?? []
  return { info, inbox: [...new Set(advertised.length ? advertised : urls('read'))] }
}
