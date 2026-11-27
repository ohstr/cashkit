// Cash Zaps (NIP-CZ). Sending is a zap transfer (`zap_target` for a pubkey
// recipient on an event) of a pubkey bill, chosen by the recipient's 10522;
// once the bill exists (from the reply or a lookup after a lost reply) its
// 9522 is built, stored with the call and published once. Receiving lists
// incoming 9522s through rules 1–8; claiming checks rule 9 with the bill's
// own status and keeps the bill with its zap fields.
import {
  bySigning,
  cashZapTags,
  chainForHrp,
  decodeToken,
  incomingZapFilter,
  isSpent,
  KIND_CASH_ZAP,
  newRequestId,
  ownClaim,
  verifyCashZap,
  zapFieldsFromEvent,
  type CashZapInfo,
  type NostrEvent,
  type Target,
} from '../core/index.js'
import { CashClient, readEvents } from '../client/index.js'
import { lockedHoldings } from './bills.js'
import { tokenFacts, type Ctx } from './context.js'
import { CashkitError, classifyReadError } from './errors.js'
import { addHolding, appendActivity, heldHoldings } from './ledger.js'
import { unitForToken } from './views.js'
import { runTransfer, setZapPublisher } from './kinds.js'
import { DEFAULT_SETTINGS, type Holding } from './model.js'
import { parseTarget } from './target.js'

import { zapRouting } from './zapRouting.js'

const READ_MS = 2500

export interface ZapInput {
  /** A pubkey, npub or NIP-05 name; or a ConnectionKey taken from the recipient's 35522 or nconnection, with its platform and IA. */
  readonly to: string | { readonly connectionKey: string; readonly platform: string; readonly ia: string }
  readonly amountMillis: bigint
  /** Local correlation only; never published. */
  readonly attemptId?: string
  /** Restrict source selection to the chain chosen by the sender. */
  readonly chain?: string
  /** Additional preference read relays. These do not become publication targets. */
  readonly recipientReadRelays?: readonly string[]
  /** The zapped event: its `a` coordinate (the bill is signed over it), else its `e` id; `k` its kind. None: a profile zap, never counted. */
  readonly target?: { readonly e?: string; readonly a?: string; readonly k?: string }
  readonly content?: string
  /** The sender's relays: read for the recipient's 10522, and written to. */
  readonly relays: readonly string[]
}

export interface ZapSent {
  /** A relay accepted the signed event. */
  readonly published: boolean
  readonly eventId?: string
  /** False when the Hub ignored `zap_target` (no zap signature) or the zap names no event: valid, never counted. */
  readonly countable: boolean
  readonly reason?: 'no_zap_signature' | 'no_target' | 'connection_key'
  readonly relays: readonly string[]
}

const life = (h: Holding) => h.expiresAt ?? Number.MAX_SAFE_INTEGER
const xonly = (k: string | undefined) => (k !== undefined && k.length === 66 ? k.slice(2) : k)

/** The bill to zap from: a pubkey bill on an accepted chain covering the amount; a listed minter first, then the longest life. */
function pickBill(held: readonly Holding[], amount: bigint, info: CashZapInfo | undefined, chain?: string): Holding | undefined {
  const ok = held.filter((h) => {
    if (h.mode !== 'pubkey' || h.throwawayKey !== undefined || h.amount === undefined || h.amount < amount) return false
    const billChain = chainForHrp(decodeToken(h.token).hrp)
    return billChain !== undefined && (chain === undefined || chain === billChain) &&
      (!info?.chains.length || info.chains.includes(billChain))
  })
  const listed = (h: Holding) => (info?.mints ?? []).some((m) => xonly(m.minter) === xonly(h.minterPubkey))
  const better = (a: Holding, b: Holding) => Number(listed(b)) - Number(listed(a)) || life(b) - life(a)
  return ok.reduce<Holding | undefined>((m, h) => (m === undefined || better(h, m) < 0 ? h : m), undefined)
}

/** Which bill `sendZap` would use, read-only: so an app can warn about its expiry before sending. */
export interface ZapPlan {
  readonly holdingId: string
  readonly amountMillis: bigint
  readonly chain?: string
  /** Unix seconds; undefined for a bill that never expires. */
  readonly expiresAt?: number
  readonly minter?: string
  /** The minter is in the recipient's 10522 `mint` tags. */
  readonly listed: boolean
}

/** The same selection as `sendZap` (recipient's chains and minters, then longest life); nothing is moved or published. */
export async function planZap(ctx: Ctx, o: Pick<ZapInput, 'to' | 'amountMillis' | 'chain' | 'recipientReadRelays' | 'relays'>): Promise<ZapPlan> {
  if (o.amountMillis <= 0n) throw new CashkitError('invalid_input', 'a zap is for a positive amount')
  let info: CashZapInfo | undefined
  if (typeof o.to === 'string') {
    const rt = await parseTarget(o.to, { ...(ctx.deps.fetch !== undefined && { fetch: ctx.deps.fetch }), random: ctx.random })
    if (rt.kind !== 'pubkey') throw new CashkitError('usage', 'zap a pubkey, or a ConnectionKey with its platform and IA')
    info = (await zapRouting(ctx, rt.target.identityValue, [...new Set([...o.relays, ...(o.recipientReadRelays ?? [])])])).info
  }
  const locked = await lockedHoldings(ctx)
  const held = (await ctx.read(heldHoldings)).filter((h) => !locked.has(h.id))
  const h = pickBill(held, o.amountMillis, info, o.chain)
  if (h === undefined) throw new CashkitError('invalid_input', 'no pubkey bill on a chain the recipient accepts covers this amount', { reason: 'no_zap_bill' })
  const chain = chainForHrp(decodeToken(h.token).hrp)
  const listed = (info?.mints ?? []).some((m) => xonly(m.minter) === xonly(h.minterPubkey))
  return {
    holdingId: h.id, amountMillis: h.amount!, listed,
    ...(chain !== undefined && { chain }),
    ...(h.expiresAt !== undefined && { expiresAt: h.expiresAt }),
    ...(h.minterPubkey !== undefined && { minter: h.minterPubkey }),
  }
}

export async function sendZap(ctx: Ctx, o: ZapInput): Promise<ZapSent> {
  if (o.amountMillis <= 0n) throw new CashkitError('invalid_input', 'a zap is for a positive amount')
  const signer = await ctx.requireSigner()
  let to: Target
  let p: { value: string; platform?: string }
  let ia: string | undefined
  let info: CashZapInfo | undefined
  let inbox: readonly string[] = []
  if (typeof o.to === 'string') {
    const rt = await parseTarget(o.to, { ...(ctx.deps.fetch !== undefined && { fetch: ctx.deps.fetch }), random: ctx.random })
    if (rt.kind !== 'pubkey') throw new CashkitError('usage', 'zap a pubkey, or a ConnectionKey with its platform and IA')
    to = rt.target
    p = { value: rt.target.identityValue }
    const route = await zapRouting(ctx, p.value, [...new Set([...o.relays, ...(o.recipientReadRelays ?? [])])])
    info = route.info
    inbox = route.inbox
  } else {
    to = { identityType: 'connection_key', identityValue: o.to.connectionKey, iaPubkey: o.to.ia }
    p = { value: o.to.connectionKey, platform: o.to.platform }
    ia = o.to.ia
  }
  const locked = await lockedHoldings(ctx)
  const held = (await ctx.read(heldHoldings)).filter((h) => !locked.has(h.id))
  const h = pickBill(held, o.amountMillis, info, o.chain)
  if (h === undefined) throw new CashkitError('invalid_input', 'no pubkey bill on a chain the recipient accepts covers this amount', { reason: 'no_zap_bill' })
  const zapTarget = to.identityType === 'pubkey' ? (o.target?.a ?? o.target?.e) : undefined
  const relays = [...new Set([...inbox, ...o.relays])]
  const attemptId = o.attemptId ?? newRequestId(ctx.random)
  if (await zapCall(ctx, attemptId)) throw new CashkitError('conflict', 'This Cash Zap attempt already exists')
  await runTransfer(ctx, {
    zapAttempt: attemptId,
    op: 'zap',
    source: h,
    to,
    destination: to.identityType === 'pubkey' ? { kind: 'pubkey', pubkey: to.identityValue } : { kind: 'connection_key', key: to.identityValue, platform: p.platform ?? '', ia: ia ?? '' },
    keep: 'handoff',
    amount: o.amountMillis,
    ...(o.amountMillis < h.amount! && { split: o.amountMillis }),
    ...(zapTarget !== undefined && { zapTarget }),
    display: p.platform !== undefined ? `${p.platform} connection` : signer.pubkey === p.value ? 'self' : p.value,
    zap: JSON.stringify({ p: p.value, ...(p.platform !== undefined && { platform: p.platform }), ...(ia !== undefined && { ia }), ...(o.target?.e !== undefined && zapTarget !== o.target.a && { e: o.target.e }), ...(o.target?.a !== undefined && { a: o.target.a }), ...(o.target?.k !== undefined && { k: o.target.k }), content: o.content ?? '', relays }),
  })
  const call = await zapCall(ctx, attemptId)
  const ev = call?.zapEvent !== undefined ? (JSON.parse(call.zapEvent) as NostrEvent) : undefined
  const countable = ev !== undefined && call?.created?.zap !== undefined && zapTarget !== undefined
  return {
    ...(ev !== undefined && { eventId: ev.id }),
    published: call?.zapPublished === true,
    countable,
    ...(!countable && { reason: to.identityType !== 'pubkey' ? ('connection_key' as const) : zapTarget === undefined ? ('no_target' as const) : ('no_zap_signature' as const) }),
    relays,
  }
}

async function zapCall(ctx: Ctx, attemptId: string) {
  const calls = (await ctx.read(t => t.list('pendingCalls'))).filter(c => c.params?.zapAttempt === attemptId)
  // oxlint-disable-next-line unicorn/no-array-sort -- sorts the fresh array filter returned
  return calls.find(c => c.zapPublished) ?? calls.sort((a, b) => b.attempts - a.attempts || b.createdAt - a.createdAt)[0]
}

export async function zapStatus(ctx: Ctx, attemptId: string): Promise<'published' | 'failed' | 'pending' | 'unknown'> {
  const call = await zapCall(ctx, attemptId)
  if (!call) return 'unknown'
  if (call.zapPublished) return 'published'
  if (call.state === 'done' && (call.outcome === 'not_applied' || call.outcome === 'not_sent')) return 'failed'
  return 'pending'
}

/** Builds and stores a zap's 9522 once, from its call's bill and context, then publishes it; a relay's acceptance is recorded. */
async function publishZap(ctx: Ctx, callId: string): Promise<void> {
  const call = await ctx.read((t) => t.get('pendingCalls', callId))
  const raw = call?.params?.['zap']
  if (call === undefined || raw === undefined) return
  const z = JSON.parse(raw) as { p: string; platform?: string; ia?: string; e?: string; a?: string; k?: string; content: string; relays: string[] }
  let ev: NostrEvent
  if (call.zapEvent !== undefined) ev = JSON.parse(call.zapEvent) as NostrEvent
  else {
    const hid = call.created?.handoffId
    const ho = hid !== undefined ? await ctx.read((t) => t.get('handoffs', hid)) : undefined
    if (ho === undefined) return
    const token = await ctx.open(ho.handoff)
    const tok = decodeToken(token)
    const signed = call.created?.zap
    const tags = cashZapTags({
      recipient: { value: z.p, ...(z.platform !== undefined && { platform: z.platform }) },
      amountMillis: call.amount,
      chain: chainForHrp(tok.hrp) ?? '',
      token,
      walletPubkey: tok.walletPubkey,
      ...(z.ia !== undefined && { ia: z.ia }),
      // An `a` tag only when the bill was signed over it; never `a` after signing over `e`.
      ...(z.e !== undefined && { e: z.e }),
      ...(z.a !== undefined && { a: z.a }),
      ...(z.k !== undefined && { k: z.k }),
      ...(signed !== undefined && { issuedAt: signed.issuedAt, expiresAt: signed.expiresAt }),
    })
    const signer = await ctx.requireSigner()
    ev = await signer.signEvent({ kind: KIND_CASH_ZAP, created_at: ctx.nowSeconds(), tags, content: z.content })
    await ctx.commit(async (t) => {
      const cur = (await t.get('pendingCalls', callId))!
      if (cur.zapEvent === undefined) await t.put('pendingCalls', { ...cur, zapEvent: JSON.stringify(ev), version: cur.version + 1 }, cur.version)
    })
  }
  const acks = await Promise.all(z.relays.map((r) => ctx.deps.relays.publish(r, ev).catch(() => undefined)))
  if (!acks.some((a) => a?.ok === true)) return
  await ctx.commit(async (t) => {
    const cur = await t.get('pendingCalls', callId)
    if (cur !== undefined && cur.zapPublished !== true) await t.put('pendingCalls', { ...cur, zapPublished: true, version: cur.version + 1 }, cur.version)
  })
}

/**
 * Publishes again every applied zap whose 9522 no relay has accepted yet
 * (signing failed, or every relay refused or was down): the 9522 is the
 * recipient's only notice of the zap. Returns how many were tried.
 */
export async function republishZaps(ctx: Ctx): Promise<number> {
  const due = (await ctx.read((t) => t.list('pendingCalls'))).filter((c) => c.kind === 'transfer' && c.state === 'done' && c.outcome === 'applied' && c.params?.['zap'] !== undefined && c.zapPublished !== true)
  for (const c of due) await publishZap(ctx, c.id).catch(() => undefined)
  return due.length
}

setZapPublisher(publishZap)

export interface ZapView {
  readonly event: NostrEvent
  readonly id: string
  readonly from: string
  readonly amountMillis: bigint
  readonly chain?: string
  readonly minter?: string
  /** Rules 1–6 hold: shown. */
  readonly valid: boolean
  /** The minter is trusted by this wallet or listed in the user's 10522. */
  readonly trusted: boolean
  readonly countable: boolean
  /** "Issued", never "received" before rule 9. */
  readonly status: 'issued' | 'claimed' | 'invalid'
  readonly ia?: string
  readonly issuedAt?: number
  readonly expiresAt?: number
  readonly possiblyExpired: boolean
  readonly target?: string
  /**
   * NIP-CZ §Counting: a token counts once, however many copies share its `w`.
   * Set on every copy but the one chosen for its `w` (the copy whose Minter is
   * trusted, else the earliest): the id of that chosen entry. A copy is never
   * countable and never approvable. Absent on a token's only copy.
   */
  readonly copyOf?: string
  /**
   * Copies of this `w` recover different Minters and none is trusted: a
   * re-signed or re-tagged copy recovers a random Minter (NIP-CZ rules 6–7),
   * so none of them can be told to be the issuer. Never approvable; claim
   * refuses it (`copy_contested`) until a Minter is trusted.
   */
  readonly contested?: true
  /**
   * An app may offer to approve this entry's Minter (`approveMinter`): rules
   * 1–6 hold, its Minter is not yet trusted, and no other copy of its `w`
   * recovers a different Minter (NIP-CZ §Receiving).
   */
  readonly approvable: boolean
}

type Draft = { -readonly [K in keyof ZapView]: ZapView[K] }

/** One valid copy of a token, as kept for claim(): its event and recovered Minter. */
interface Copy { readonly id: string; readonly minter: string; readonly trusted: boolean }

/**
 * Groups valid entries by `w`: the trusted copy (else, when every copy recovers
 * one Minter, the earliest) is the entry and the rest are marked `copyOf` it;
 * copies recovering different Minters with none trusted are all `contested`.
 */
function markCopies(out: Draft[]): void {
  const groups = new Map<string, Draft[]>()
  for (const z of out) {
    const w = z.valid ? z.event.tags.find((t) => t[0] === 'w')?.[1] : undefined
    if (w === undefined || z.minter === undefined) continue
    groups.set(w, [...(groups.get(w) ?? []), z])
  }
  for (const g of groups.values()) {
    if (g.length < 2) continue
    const byAge = (a: Draft, b: Draft) => a.event.created_at - b.event.created_at || a.id.localeCompare(b.id)
    // oxlint-disable-next-line unicorn/no-array-sort -- sorts a fresh copy
    const trusted = [...g].filter((z) => z.trusted).sort((a, b) => Number(b.countable) - Number(a.countable) || byAge(a, b))
    const oneMinter = new Set(g.map((z) => xonly(z.minter))).size === 1
    // oxlint-disable-next-line unicorn/no-array-sort -- sorts a fresh copy
    const chosen = trusted[0] ?? (oneMinter ? [...g].sort(byAge)[0] : undefined)
    for (const z of g) {
      if (chosen === undefined) {
        z.contested = true
        z.approvable = false
        z.countable = false
      } else if (z !== chosen) {
        z.copyOf = chosen.id
        z.approvable = false
        z.countable = false
      }
    }
  }
}

/** The user's own 10522 as the last zap list read it, per wallet and identity: claim() trusts its Minters as list() did. */
const ownInfo = new WeakMap<Ctx, { readonly pubkey: string; readonly info: CashZapInfo | undefined }>()

/** The valid copies of each `w` the last zap list saw, per wallet: claim() refuses an untrusted copy another copy contests. */
const seenCopies = new WeakMap<Ctx, Map<string, readonly Copy[]>>()

/** Incoming 9522s for this user, each through rules 1–8. Nothing is claimed. */
export async function listZaps(ctx: Ctx, o: { relays: readonly string[]; connectionKeys?: readonly string[] }): Promise<ZapView[]> {
  const me = (await ctx.requireSigner()).pubkey
  const { info: mine, inbox } = await zapRouting(ctx, me, o.relays)
  ownInfo.set(ctx, { pubkey: me, info: mine })
  const relays = [...new Set([...inbox, ...o.relays])]
  const evs = await readEvents(ctx.deps.relays, relays, incomingZapFilter([me, ...(o.connectionKeys ?? [])]), READ_MS).catch(() => [])
  const trusted = (await ctx.settings()).trustedMinters
  const held = await ctx.read((t) => t.list('holdings'))
  const now = ctx.nowSeconds()
  const seen = new Set<string>()
  const out: Draft[] = []
  for (const ev of evs) {
    if (seen.has(ev.id)) continue
    seen.add(ev.id)
    const v = verifyCashZap(ev, { ...(mine !== undefined && { zapInfo: mine }), trusted })
    const t = v.tags
    const claimed = t !== undefined && held.some((h) => h.walletPubkey === t.w)
    out.push({
      id: ev.id,
      event: ev,
      from: ev.pubkey,
      amountMillis: t?.amountMillis ?? 0n,
      ...(t?.chain !== undefined && { chain: t.chain }),
      ...(v.minter !== undefined && { minter: v.minter }),
      valid: v.valid,
      trusted: v.rules[8] === true,
      countable: v.countable,
      status: !v.valid ? 'invalid' : claimed ? 'claimed' : 'issued',
      ...(t?.ia !== undefined && { ia: t.ia }),
      ...(t?.issuedAt !== undefined && { issuedAt: t.issuedAt }),
      ...(t?.expiresAt !== undefined && { expiresAt: t.expiresAt }),
      possiblyExpired: t?.expiresAt !== undefined && t.expiresAt !== 0 && t.expiresAt < now,
      ...((t?.a ?? t?.e) !== undefined && { target: (t?.a ?? t?.e)! }),
      approvable: v.valid && v.minter !== undefined && v.rules[8] !== true,
    })
  }
  markCopies(out)
  const copies = new Map<string, Copy[]>()
  for (const z of out) {
    const w = z.valid ? z.event.tags.find((x) => x[0] === 'w')?.[1] : undefined
    if (w !== undefined && z.minter !== undefined) copies.set(w, [...(copies.get(w) ?? []), { id: z.id, minter: z.minter, trusted: z.trusted }])
  }
  seenCopies.set(ctx, copies)
  return out
}

/** Other valid copies of `w` (from the last list, and from `relays` when given) recovering a Minter other than `minter`. */
async function rivalCopies(ctx: Ctx, w: string, id: string, minter: string, relays: readonly string[] | undefined): Promise<Copy[]> {
  const known = [...(seenCopies.get(ctx)?.get(w) ?? [])]
  if (relays !== undefined && relays.length > 0) {
    const evs = await readEvents(ctx.deps.relays, relays, { kinds: [KIND_CASH_ZAP], '#w': [w] }, READ_MS).catch(() => [])
    const trusted = (await ctx.settings()).trustedMinters
    for (const ev of evs) {
      const v = verifyCashZap(ev, { trusted })
      if (v.valid && v.minter !== undefined && v.tags?.w === w) known.push({ id: ev.id, minter: v.minter, trusted: v.rules[8] === true })
    }
  }
  return known.filter((c) => c.id !== id && xonly(c.minter) !== xonly(minter))
}

/** Approves a minter for one chain. Its network cannot be verified from the token: the app should say so. */
export async function approveMinter(ctx: Ctx, minter: string, chain: string): Promise<{ readonly networkUnverifiable: true }> {
  if (!/^0[23][0-9a-f]{64}$/.test(minter)) throw new CashkitError('invalid_input', 'a minter is a 33-byte compressed key, 66 lowercase hex')
  await ctx.commit(async (t) => {
    const cur = await t.get('settings', 'settings')
    const list = cur?.trustedMinters ?? []
    if (list.some((m) => m.minter === minter && m.chain === chain)) return
    const next = { id: 'settings', ...DEFAULT_SETTINGS, ...cur, trustedMinters: [...list, { minter, chain }], version: (cur?.version ?? 0) + 1 }
    await t.put('settings', next, cur?.version ?? 0)
  })
  return { networkUnverifiable: true }
}

/**
 * Claims an incoming zap (rule 9): it must pass rules 1–6 and 8 (a
 * minter trusted by this wallet or listed in the user's own 10522, read
 * from `relays` or else as the last zap list read it; any other only once
 * approved); then the bill's own `cash_status`
 * must show this wallet's slice unclaimed at exactly the zap's amount. The
 * bill is kept with its zap fields (its provenance needs them) and the
 * expiry its status reports. Nothing is published.
 */
export async function claimZap(ctx: Ctx, ev: NostrEvent, opts: { relays?: readonly string[] } = {}): Promise<Holding> {
  const me = (await ctx.requireSigner()).pubkey
  const trusted = (await ctx.settings()).trustedMinters
  const cached = ownInfo.get(ctx)
  const mine = opts.relays !== undefined ? (await zapRouting(ctx, me, opts.relays)).info : cached?.pubkey === me ? cached.info : undefined
  const v = verifyCashZap(ev, { ...(mine !== undefined && { zapInfo: mine }), trusted })
  if (!v.valid || v.tags === undefined || v.token === undefined) throw new CashkitError('invalid_input', `this Cash Zap fails rule ${v.failed}`, { reason: 'zap_invalid' })
  if (v.rules[8] !== true) {
    // NIP-CZ §Counting/§Security "Copies": a re-signed or re-tagged copy of a token recovers another,
    // random Minter. Never offer to approve one while another copy of its `w` recovers a different one.
    const rivals = v.minter !== undefined ? await rivalCopies(ctx, v.tags.w, ev.id, v.minter, opts.relays) : []
    if (rivals.length > 0) {
      const of = rivals.find((c) => c.trusted)
      throw new CashkitError('invalid_input', of !== undefined
        ? `this Cash Zap is a copy of ${of.id}, whose Minter is trusted: claim that one`
        : 'copies of this Cash Zap’s token recover different Minters, so none can be approved', { reason: 'copy_contested' })
    }
    const minter = v.minter
    const approved = minter !== undefined && (await ctx.confirmations.ask({ type: 'approveMinter', minter, chain: v.tags.chain, networkUnverifiable: true }))
    if (!approved) throw new CashkitError('auth', 'this zap’s minter is not trusted: approve it first', { reason: 'minter_untrusted' })
    await approveMinter(ctx, minter, v.tags.chain)
  }
  if (v.tags.p.kind !== 'pubkey' || v.tags.p.value !== me) throw new CashkitError('usage', 'only a zap to this wallet’s pubkey is claimed here', { reason: 'not_for_this_wallet' })
  const zap = zapFieldsFromEvent(ev, v.tags)
  const client = new CashClient(ctx.clientDeps, v.token, zap)
  const credential = bySigning(await ctx.requireSigner())
  let result
  try {
    result = await client.cashStatus(credential, 'mine')
  } catch (err) {
    // NIP-CZ §Receiving: a token's state comes from `cash_status` only, and a timeout MUST NOT be
    // reported as spent. CashClient.cashStatus (via oneItemError) throws only for a no-answer or a Hub
    // refusal, which classifyReadError maps to a retryable read error — never `spent` — so the caller
    // asks again rather than treating a still-claimable zap as gone.
    throw classifyReadError(err)
  }
  // Only an explicit tombstone in the Hub's answer means the bill is gone.
  if (isSpent(result)) throw new CashkitError('spent', 'this zap’s bill is gone, so it cannot be claimed', { reason: 'zap_unclaimable' })
  let own
  try {
    own = ownClaim(result.recipients, credential, ctx.nowSeconds())
  } catch {
    throw new CashkitError('invalid_input', 'this zap’s bill is not this wallet’s alone at its amount', { reason: 'rule_9' })
  }
  if (!own.claimable) throw new CashkitError('invalid_input', `this zap’s slice is ${own.reason}, so it cannot be claimed`, { reason: 'rule_9' })
  const full = own.row
  if (full.amount_millis !== v.tags.amountMillis) throw new CashkitError('invalid_input', 'this zap’s bill is not this wallet’s alone at its amount', { reason: 'rule_9' })
  const f = tokenFacts(v.tags.cash)
  return ctx.commit(async (t) => {
    const h = await addHolding(
      t,
      {
        token: v.tags!.cash,
        walletPubkey: v.tags!.w,
        hubGroup: f.hubGroup,
        relayUrls: v.token!.relays,
        amount: v.tags!.amountMillis,
        verified: true,
        mode: 'pubkey',
        protection: 'none',
        minterPubkey: v.minter!,
        minterXonly: xonly(v.minter)!,
        ...(full.expires_at !== undefined && { expiresAt: full.expires_at }),
        ...(zap !== undefined && { zap }),
        // The 9522's id (NIP-CP §Kind 9525 `source`): kept so this bill's pocket entry carries it and a
        // restoring device can re-fetch the 9522 to recover the provenance (NIP-CZ §Receiving).
        zapSource: ev.id,
        origin: 'zap',
      },
      { now: ctx.now(), random: ctx.random },
    )
    await appendActivity(t, ctx.now(), { action: 'receive', amount: v.tags!.amountMillis, holdingId: h.id, mode: 'pubkey', unit: unitForToken(h.token) ?? 'loki' })
    return h
  })
}

