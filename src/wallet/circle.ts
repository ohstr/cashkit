// Circles (design §6.7, NIP-CW): joining over the private transport only,
// with the join written ahead and settled by a join lookup when its reply is
// lost; the member's Circle Wallet as fields and its own secret (never a
// URI); member requests and the notifications that move a wallet's key.
import {
  buildMemberRequest,
  connectionKeyFromSecret,
  decodeCircleHubConnection,
  decodeLookupDone,
  isRenewal,
  parseCreateCircleWalletResult,
  sniff,
  toHex,
  validateJoinTerms,
  type CashLookupResult,
  type CircleWalletDetails,
  type JoinTerms,
  type MemberAction,
  type NostrEvent,
  type Renewal,
  type Signer,
} from '../core/index.js'
import { CircleWalletClient, ClientError, connectCircle, inspectConnection, NwcClient, WalletError, type CircleHub, type ConnectCircleOptions, type HubView, type TypedOutcome } from '../client/index.js'
import { validateRequestedAmount } from './amounts.js'
import type { Ctx } from './context.js'
import { unverifiedAnswer } from './confirm.js'
import { CashkitError, fromWalletError } from './errors.js'
import { appendActivity } from './ledger.js'
import type { CircleDetailsRow, Connection, PendingJoin, Sealed } from './model.js'

export interface JoinTermsInput {
  /** Send cap per budget period, in milli-units. */
  readonly maxAmount: bigint
  /** Receive cap per budget period, in milli-units. */
  readonly maxReceive: bigint
  /** Lifetime in seconds; 0 or omitted lets the Hub choose its default. */
  readonly expirySeconds?: number
  readonly budgetRenewal?: Renewal
}

export interface JoinOptions {
  readonly name?: string
  readonly makeDefault?: boolean
  /** Asked once for a `circlehub1` whose signature does not verify. */
  readonly confirmUnverified?: (view: HubView) => Promise<boolean>
  /**
   * Asked before anything is signed when the Hub cannot rotate a wallet to a
   * new key: losing the connection secret then makes the balance
   * unreachable. Resolve true to join anyway; back the secret up with
   * `circles.exportConnectionSecret` after.
   */
  readonly confirmNoRecovery?: () => Promise<boolean>
}

/** Carries no secret and no connection string. */
export interface JoinResult {
  readonly name: string
  readonly isDefault: boolean
  readonly walletPubkey: string
  readonly relays: readonly string[]
  readonly connectionPubkey: string
  readonly expiresAt: number
  readonly maxAmount: bigint
  readonly maxReceive: bigint
  readonly feesPpm: number
  readonly dustThresholdMillis: bigint
  readonly budgetRenewal: string
  /** Whether the wallet can be moved to a new key if its secret is lost. */
  readonly rotatable: boolean
  readonly network?: string
  readonly testNetwork: boolean
  /** Required terms the details did not carry; shown as unknown. */
  readonly missingTerms: readonly string[]
}

export interface CircleView {
  readonly name: string
  readonly hubPubkey: string
  readonly hubLabel: string
  readonly walletPubkey: string
  readonly connectionPubkey: string
  readonly maxAmount: bigint
  readonly maxReceive: bigint
  readonly expiresAt: number
  readonly feesPpm: number
  readonly dustThresholdMillis: bigint
  readonly budgetRenewal: string
  /** From the join's details, never from the Hub's current `get_info`. */
  readonly rotatable: boolean
  /** The Hub's rotation delay from the join's details, when it serves rotation. */
  readonly rotationDelaySecs?: number
  readonly frozen: boolean
  /** The key moved to one this device does not hold: recover on the device that does. */
  readonly moved: boolean
  /** A pending rotation: one this device asked for, or (`elsewhere`) one another of the member's devices did, as told at `adopt`. `since`: when this device asked for it, or learned of the other one; the Hub's own start is no earlier. */
  readonly rotation?: { readonly newConnectionPubkey: string; readonly completesAt?: number; readonly since: number; readonly elsewhere?: true }
}

/** A connection-layer failure, as the wallet reports it; nothing was signed or sent. */
function connectError(err: unknown): CashkitError {
  if (err instanceof CashkitError) return err
  if (err instanceof WalletError) return fromWalletError(err)
  if (err instanceof ClientError) {
    switch (err.code) {
      case 'connection_invalid':
      case 'connection_mismatch':
        return new CashkitError('invalid_input', err.message, { reason: err.code, cause: err })
      case 'connection_unverified':
      case 'not_accepting':
        return new CashkitError('auth', err.message, { reason: err.code, cause: err })
      case 'join_unavailable':
        return new CashkitError('network', err.message, { reason: err.code, cause: err })
      default:
        return new CashkitError('network', `the Circle Wallet Hub could not be reached, so nothing was sent: ${err.message}`, { cause: err })
    }
  }
  return new CashkitError('internal', (err as Error).message, { cause: err })
}

async function connect(ctx: Ctx, hub: string, o: ConnectCircleOptions): Promise<CircleHub> {
  try {
    return await connectCircle(ctx.clientDeps, hub, o)
  } catch (err) {
    throw connectError(err)
  }
}

/** `SuggestName`: the label slugged, else "circle", made unique. */
export function suggestName(taken: readonly string[], base: string, label: string): string {
  const slug = label.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '')
  const root = slug !== '' ? slug : base
  if (!taken.includes(root)) return root
  for (let i = 2; ; i++) if (!taken.includes(`${root}-${i}`)) return `${root}-${i}`
}

function newConnectionKey(ctx: Ctx) {
  for (;;) {
    try {
      return connectionKeyFromSecret(toHex(ctx.random(32)))
    } catch {
      // an out-of-range draw
    }
  }
}

function termsOf(t: JoinTermsInput): JoinTerms {
  validateRequestedAmount(t.maxAmount, 'maxAmount')
  if (t.maxReceive < 0n) throw new CashkitError('invalid_input', 'maxReceive cannot be negative')
  if (t.budgetRenewal !== undefined && !isRenewal(t.budgetRenewal)) throw new CashkitError('invalid_input', `budgetRenewal must be one of daily, weekly, monthly, yearly, never`)
  return { maxAmount: t.maxAmount, maxReceive: t.maxReceive, ...(t.expirySeconds !== undefined && { expiry: t.expirySeconds }), ...(t.budgetRenewal !== undefined && { budgetRenewal: t.budgetRenewal }) }
}

/** What a stored Circle Wallet row is built from: a pending join's fields, or an adopt's. */
type WalletSource = Pick<PendingJoin, 'id' | 'name' | 'makeDefault' | 'hubLabel' | 'hubPubkey' | 'signerPubkey' | 'proofCreatedAt' | 'connectionSecret' | 'hubConnection'>

/**
 * Adds the member's Circle Wallet and drops its pending join, in one
 * transaction. `hubConnection` is the string the answer came through when
 * it was not the join's own. An adopt (`o.adopt`) records no join and is
 * refused (`exists`) when the wallet or its connection is already held.
 */
async function addCircleWallet(
  ctx: Ctx,
  pj: WalletSource,
  d: CircleWalletDetails,
  hubIdentity: string,
  hubConnection: Sealed = pj.hubConnection,
  o: { readonly adopt?: { readonly frozen: boolean; readonly otherRotation?: Connection['otherRotation'] } } = {},
): Promise<{ row: Connection; isDefault: boolean }> {
  return ctx.commit(async (t) => {
    const conns = await t.list('connections')
    if (o.adopt !== undefined && conns.some((c) => c.kind === 'circle_wallet' && (c.circle?.connectionPubkey === pj.id || c.walletPubkey === d.walletPubkey))) {
      throw new CashkitError('exists', 'this Circle Wallet is already held here', { reason: 'wallet_exists' })
    }
    const lightning = conns.filter(isLightning)
    let name = pj.name
    if (conns.some((c) => c.id === name)) name = suggestName(conns.map((c) => c.id), 'circle', pj.hubLabel)
    const makeDefault = pj.makeDefault || lightning.length === 0
    if (makeDefault) for (const c of conns.filter((x) => x.isDefault)) await t.put('connections', { ...c, isDefault: false, version: c.version + 1 }, c.version)
    const circle: CircleDetailsRow = {
      hubPubkey: pj.hubPubkey,
      hubIdentity,
      hubLabel: pj.hubLabel,
      hubConnection,
      memberPubkey: pj.signerPubkey,
      connectionPubkey: pj.id,
      maxAmount: d.maxAmount,
      maxReceive: d.maxReceive,
      expiresAt: d.expiresAt,
      feesPpm: d.feesPpm,
      dustThresholdMillis: d.dustThresholdMillis,
      ...(d.rotationDelaySecs !== undefined && { rotationDelaySecs: d.rotationDelaySecs }),
      budgetRenewal: d.budgetRenewal,
      createdAt: pj.proofCreatedAt,
    }
    const row: Connection = {
      id: name, kind: 'circle_wallet', isDefault: makeDefault, walletPubkey: d.walletPubkey, relays: d.relays, secret: pj.connectionSecret, circle,
      ...(o.adopt?.frozen === true && { frozen: true }),
      ...(o.adopt?.otherRotation !== undefined && { otherRotation: o.adopt.otherRotation }),
      version: 1,
    }
    await t.put('connections', row, 0)
    if (o.adopt !== undefined) return { row, isDefault: makeDefault }
    await t.delete('pendingJoins', pj.id)
    await appendActivity(t, ctx.now(), { action: 'join', circle: pj.hubLabel !== '' ? pj.hubLabel : pj.hubPubkey, connection: name })
    return { row, isDefault: makeDefault }
  })
}

function joinResult(row: Connection, d: CircleWalletDetails, hub: CircleHub | undefined): JoinResult {
  const network = hub?.view().network
  return {
    name: row.id,
    isDefault: row.isDefault,
    walletPubkey: d.walletPubkey,
    relays: d.relays,
    connectionPubkey: d.connectionPubkey,
    expiresAt: d.expiresAt,
    maxAmount: d.maxAmount,
    maxReceive: d.maxReceive,
    feesPpm: d.feesPpm,
    dustThresholdMillis: d.dustThresholdMillis,
    budgetRenewal: d.budgetRenewal,
    rotatable: d.rotationDelaySecs !== undefined,
    ...(network !== undefined && { network }),
    testNetwork: hub?.view().testNetwork ?? false,
    missingTerms: d.missingTerms,
  }
}

const pendingJoinError = (id: string, cause?: unknown) =>
  new CashkitError('indeterminate', `the join got no decided answer, so whether the wallet was made is unknown; settle() looks it up (pending join ${id})`, { reason: 'join_pending', ...(cause !== undefined && { cause }) })

/**
 * Joins a circle through its `circlehub1` string, over the private
 * transport only. The connection key is generated here and only its pubkey
 * leaves the device; the join is written ahead (deadline = proof
 * `created_at` + 300) before it is sent. A refusal is final for that proof
 * (a retry signs a new one with a new key); `REQUEST_REUSED` or a lost reply
 * leaves the join pending for `settle()`'s lookup.
 */
export async function joinCircle(ctx: Ctx, hubString: string, t: JoinTermsInput, o: JoinOptions = {}): Promise<JoinResult> {
  const kind = sniff(hubString.trim())
  if (kind === 'cashhub' || kind === 'cashorder') throw new CashkitError('invalid_input', 'that is a Cash Hub or Order connection, not a Circle Wallet Hub: a circle is joined through its circlehub1 string', { reason: 'connection_invalid' })
  if (kind !== 'circlehub') throw new CashkitError('invalid_input', 'not a circlehub1 connection string', { reason: 'connection_invalid' })
  const terms = termsOf(t)
  const signer = await ctx.requireSigner()
  const hub = await connect(ctx, hubString, { confirmUnverified: unverifiedAnswer(ctx.confirmations, o.confirmUnverified), purpose: 'join' })
  const over = validateJoinTerms(hub.circle, terms)
  if (over !== undefined) throw new CashkitError('invalid_input', `${over} is over this circle's limits`, { reason: 'limit_exceeded', input: over })
  const noRecovery = o.confirmNoRecovery ?? (() => ctx.confirmations.ask({ type: 'confirmNoRecovery', view: hub.view() }))
  if (hub.circle.rotation_delay_secs === undefined && !(await noRecovery())) {
    throw new CashkitError('usage', 'this circle cannot move a wallet to a new key: losing its connection secret would make the balance unreachable, and that was not confirmed', { reason: 'no_recovery_unconfirmed' })
  }
  const hubPubkey = hub.connection.walletPubkey
  return ctx.spend(async () => {
    const opId = ctx.newOpId('join')
    const [conns, joins] = await ctx.read(async (x) => [await x.list('connections'), await x.list('pendingJoins')] as const)
    if (conns.some((c) => c.circle?.hubPubkey === hubPubkey)) throw new CashkitError('exists', 'you already hold a wallet in this circle', { reason: 'wallet_exists' })
    if (joins.some((j) => j.hubPubkey === hubPubkey && j.needsUser === undefined)) throw new CashkitError('conflict', 'a join to this circle is still pending; settle() resolves it', { reason: 'join_pending' })
    const name = o.name ?? suggestName(conns.map((c) => c.id), 'circle', hub.connection.label)
    if (conns.some((c) => c.id === name)) throw new CashkitError('exists', `a connection named "${name}" already exists`, { input: name })
    const key = newConnectionKey(ctx)
    const prepared = await hub.prepareJoin(signer, key.pubkey, terms)
    const pj: PendingJoin = {
      id: key.pubkey,
      connectionSecret: await ctx.seal(key.secret),
      hubPubkey,
      hubLabel: hub.connection.label,
      hubConnection: await ctx.seal(hubString.trim()),
      signerPubkey: signer.pubkey,
      name,
      makeDefault: o.makeDefault === true,
      proofCreatedAt: prepared.createdAt,
      deadline: prepared.deadline,
      terms: { maxAmount: terms.maxAmount, maxReceive: terms.maxReceive, expiry: terms.expiry ?? 0, budgetRenewal: terms.budgetRenewal ?? 'never' },
      device: ctx.deviceId,
      sent: false,
      at: ctx.now(),
      version: 1,
    }
    try {
      await ctx.commit((x) => x.put('pendingJoins', pj, 0))
    } catch (err) {
      throw new CashkitError('internal', 'could not record the join before sending it, so it was not sent', { cause: err })
    }
    const drop = () => ctx.commit((x) => x.delete('pendingJoins', pj.id)).catch(() => undefined)
    // Read back in a new read and open the sealed secrets before anything is sent (write-ahead).
    if (!(await joinReadsBack(ctx, pj.id, key.secret, hubString.trim()))) {
      await drop()
      throw new CashkitError('internal', 'the join read back from storage did not match what was written, so it was not sent')
    }
    // Only the unsent row this join wrote may be marked sent; a missing or already-sent row means nothing goes out.
    const markSent = () => ctx.commit(async (x) => {
      const cur = await x.get('pendingJoins', pj.id)
      if (cur === undefined || cur.sent) throw new CashkitError('internal', 'the pending join is no longer waiting to be sent, so it was not sent')
      await x.put('pendingJoins', { ...cur, sent: true, version: cur.version + 1 }, cur.version)
    })
    ctx.emit({ op: 'join', phase: 'sent', id: opId })
    let r
    try {
      r = await hub.join(signer, prepared, terms, { beforePublish: markSent })
    } catch (err) {
      ctx.emit({ op: 'join', phase: 'failed', id: opId })
      const cur = await ctx.read((x) => x.get('pendingJoins', pj.id))
      if (cur?.sent !== true) {
        await drop()
        throw connectError(err)
      }
      throw pendingJoinError(pj.id, err)
    }
    const out = r.outcomes[0]
    if (out?.state === 'result' && out.value !== undefined) {
      let saved
      try {
        saved = await addCircleWallet(ctx, pj, out.value, hub.connection.hubIdentity)
      } catch (err) {
        throw new CashkitError('internal', 'your new circle wallet was made but could not be saved; settle() saves it from the join lookup', {
          cause: err,
          recovery: `Wallet ${out.value.walletPubkey} on relays ${out.value.relays.join(', ')}; its secret is the pending join's connection secret (circles.exportConnectionSecret("${pj.id}")).`,
          recoveryHandoffs: [out.value.walletPubkey, ...out.value.relays],
        })
      }
      ctx.emit({ op: 'join', phase: 'committed', id: opId })
      return joinResult(saved.row, out.value, hub)
    }
    ctx.emit({ op: 'join', phase: 'failed', id: opId })
    if (out?.state === 'error' && out.error !== undefined && out.error.code !== 'REQUEST_REUSED') {
      // Every join code but REQUEST_REUSED is final for this proof: nothing was made.
      await drop()
      if (out.error.code === 'NOT_SENT') throw new CashkitError('network', 'the join was not sent, so nothing was made', { nwcCode: out.error.code })
      throw fromWalletError(new WalletError('create_circle_wallet', out.error.code, out.error.message ?? ''))
    }
    throw pendingJoinError(pj.id)
  })
}

/** The pending join as read back: present, unsent, and its sealed secrets open to what was written. */
async function joinReadsBack(ctx: Ctx, id: string, secret: string, hubString: string): Promise<boolean> {
  const back = await ctx.read((x) => x.get('pendingJoins', id))
  if (back === undefined || back.sent) return false
  try {
    return (await ctx.open(back.connectionSecret)) === secret && (await ctx.open(back.hubConnection)) === hubString
  } catch {
    return false
  }
}

export interface SettleJoinsReport {
  readonly joined: readonly string[]
  readonly pending: readonly string[]
  readonly needsUser: readonly string[]
}

/** A join lookup sent through one `circlehub1`: the connected Hub, its answer (undefined when none came) and the string, sealed. */
interface Looked {
  readonly hub: CircleHub
  readonly o: TypedOutcome<CashLookupResult> | undefined
  readonly via: Sealed
}

/** Connects through `via` for a lookup and looks the join up; undefined when no verified announcement was found (nothing sent). */
async function lookupThrough(ctx: Ctx, via: Sealed, signer: Signer, pj: PendingJoin): Promise<Looked | undefined> {
  let hub: CircleHub
  try {
    hub = await connectCircle(ctx.clientDeps, await ctx.open(via), { purpose: 'lookup', confirmUnverified: () => Promise.resolve(true) })
  } catch {
    return undefined
  }
  try {
    return { hub, o: await hub.lookupJoin(signer, pj.id, pj.deadline), via }
  } catch {
    return { hub, o: undefined, via }
  }
}

/** Whether a lookup was answered: a status, or `UNAUTHORIZED` (final for that lookup). Anything else counts as an omission. */
const answered = (r: Looked | undefined): boolean => (r?.o?.state === 'result' && r.o.value !== undefined) || (r?.o?.state === 'error' && r.o.error?.code === 'UNAUTHORIZED')

/** Another held `circlehub1` (added with `connections.add`) naming the join's Hub pubkey, sealed; undefined when there is none. */
async function otherHubString(ctx: Ctx, pj: PendingJoin): Promise<Sealed | undefined> {
  const own = (await ctx.open(pj.hubConnection)).trim()
  const rows = await ctx.read((t) => t.list('connections'))
  for (const c of rows) {
    if (c.kind !== 'circlehub' || c.walletPubkey !== pj.hubPubkey || c.connection === undefined) continue
    if ((await ctx.open(c.connection)).trim() !== own) return c.connection
  }
  return undefined
}

/**
 * Looks every sent pending join up, whichever device wrote it, by its
 * connection key and exact deadline, signed by the join's `pubkey`, through
 * the string the join used: `done` adds the wallet; `pending` waits;
 * `unknown` asks the member (they may join again, with a new proof and key);
 * `expired` is shown and never rejoined with that key; an `UNAUTHORIZED`
 * answer is final for that lookup. Omissions are counted; one join's failure
 * never stops the others. Past the deadline plus 360 s (the join's string may
 * have been revoked), one lookup goes through another held `circlehub1` of
 * the same Hub pubkey, if there is one; a join still unanswered then is shown
 * as unanswered.
 */
export async function settleJoins(ctx: Ctx): Promise<SettleJoinsReport> {
  // A lookup moves nothing, so joins written on another device (a restored backup) are looked up too.
  const joins = (await ctx.read((t) => t.list('pendingJoins'))).filter((j) => j.needsUser === undefined)
  const joined: string[] = []
  const pending: string[] = []
  const needsUser: string[] = []
  if (joins.length === 0) return { joined, pending, needsUser }
  const signer = await ctx.signer()
  for (const pj of joins) {
    const now = ctx.nowSeconds()
    if (!pj.sent && pj.device === ctx.deviceId) {
      // Never sent from here: dropped.
      await ctx.commit((t) => t.delete('pendingJoins', pj.id)).catch(() => undefined)
      continue
    }
    if (!pj.sent && now <= pj.deadline + 360) {
      // Another device's join this copy never saw sent (a backup taken mid-join): it may have gone out there. Once
      // nothing can still arrive it is looked up like a sent one, which moves nothing: a join that was made is
      // added, one that was not is surfaced (join_not_made) for the member to forget, never kept silently.
      pending.push(pj.id)
      continue
    }
    if (signer === undefined || signer.pubkey !== pj.signerPubkey || (pj.lookup?.retryAfter !== undefined && now < pj.lookup.retryAfter)) {
      pending.push(pj.id)
      continue
    }
    const set = (f: (x: PendingJoin) => PendingJoin) =>
      ctx.commit(async (t) => {
        const cur = await t.get('pendingJoins', pj.id)
        if (cur !== undefined) await t.put('pendingJoins', { ...f(cur), version: cur.version + 1 }, cur.version)
      })
    const late = now > pj.deadline + 360
    let r = await lookupThrough(ctx, pj.hubConnection, signer, pj)
    let viaOther = pj.lookup?.viaOther === true
    if (!answered(r) && late && !viaOther) {
      const other = await otherHubString(ctx, pj)
      if (other !== undefined) {
        viaOther = true
        await set((x) => ({ ...x, lookup: { omissions: x.lookup?.omissions ?? 0, viaOther: true } }))
        const r2 = await lookupThrough(ctx, other, signer, pj)
        if (r2 !== undefined) r = r2
      }
    }
    if (r === undefined) {
      // No verified announcement: the lookup is not sent and the join stays open.
      pending.push(pj.id)
      continue
    }
    const { o } = r
    const v = o?.state === 'result' ? o.value : undefined
    let added = false
    if (v?.status === 'done') {
      // One join's malformed or mismatching answer, or a failed save, never stops the others: it counts as an omission.
      try {
        const d = await parseCreateCircleWalletResult(decodeLookupDone(v.result).result, { signer, hubPubkey: pj.hubPubkey, connectionPubkey: pj.id })
        await addCircleWallet(ctx, pj, d, r.hub.connection.hubIdentity, r.via)
        added = true
      } catch {
        added = false
      }
    }
    if (added) {
      joined.push(pj.id)
    } else if (v?.status === 'pending') {
      await set((x) => ({ ...x, lookup: { omissions: x.lookup?.omissions ?? 0, retryAfter: v.retryAfter, ...(viaOther && { viaOther }) } }))
      pending.push(pj.id)
    } else if (v?.status === 'unknown' || v?.status === 'expired') {
      await set((x) => ({ ...x, needsUser: v.status === 'unknown' ? 'join_not_made' : 'lookup_expired' }))
      needsUser.push(pj.id)
    } else if (o?.state === 'error' && o.error?.code === 'UNAUTHORIZED') {
      await set((x) => ({ ...x, needsUser: 'auth' }))
      needsUser.push(pj.id)
    } else {
      const omissions = (pj.lookup?.omissions ?? 0) + 1
      await set((x) => ({ ...x, lookup: { omissions, ...(viaOther && { viaOther }) }, ...(late && { needsUser: 'lookup_unanswered' as const }) }))
      ;(late ? needsUser : pending).push(pj.id)
    }
  }
  return { joined, pending, needsUser }
}

export interface RecoverOptions {
  /** The name for a wallet this device does not hold yet (default: from the circle's label). */
  readonly name?: string
  readonly makeDefault?: boolean
  /** Asked once for a `circlehub1` whose signature does not verify. */
  readonly confirmUnverified?: (view: HubView) => Promise<boolean>
}

/**
 * What `circles.recover` found: the wallet, now held under the new key; a
 * rotation still pending (ask again at `retryAt`, its `completes_at`); or no
 * rotation to that key (`not_found`).
 */
export type RecoverResult =
  | { readonly state: 'done'; readonly wallet: JoinResult }
  | { readonly state: 'pending'; readonly retryAt: number }
  | { readonly state: 'not_found' }

/**
 * Recovers a Circle Wallet on the device that holds the key a rotation moved
 * it to (NIP-CW §Recovering a Lost Connection): a join lookup through the
 * circle's `circlehub1`, signed by the member's identity (the join's
 * `pubkey`), naming the new key. Its deadline is a second in the past, so a
 * Hub with no rotation to that key answers `unknown` at once. `done` is
 * checked as a join reply (its `connection_pubkey` must be the new key) and
 * the wallet is stored with the new key's secret: in place of the moved
 * connection when this device holds one, else as a new connection.
 */
export async function recoverCircle(ctx: Ctx, hubString: string, newConnectionSecret: string | undefined, o: RecoverOptions = {}): Promise<RecoverResult> {
  if (sniff(hubString.trim()) !== 'circlehub') throw new CashkitError('invalid_input', 'not a circlehub1 connection string', { reason: 'connection_invalid' })
  if (newConnectionSecret !== undefined) return recoverWithKey(ctx, hubString, newConnectionSecret, o)
  // No secret given: every rotate key memberRequestFor stored for a wallet of this circle, newest first.
  const hubPubkey = decodeCircleHubPubkey(hubString)
  // oxlint-disable-next-line unicorn/no-array-sort -- sorts the fresh array filter returned
  const stored = (await ctx.read((t) => t.list('pendingRecoveries'))).filter((r) => r.hubPubkey === hubPubkey).sort((a, b) => b.requestedAt - a.requestedAt)
  if (stored.length === 0) throw new CashkitError('usage', 'no rotate key is stored for this circle on this device: pass the new connection secret', { reason: 'no_recovery_key' })
  let pending: RecoverResult | undefined
  for (const r of stored) {
    const res = await recoverWithKey(ctx, hubString, await ctx.open(r.newSecret), o)
    if (res.state === 'done') return res
    if (res.state === 'pending' && (pending === undefined || (pending.state === 'pending' && res.retryAt < pending.retryAt))) pending = res
  }
  return pending ?? { state: 'not_found' }
}

/** The Hub pubkey (TLV 0) of a `circlehub1` string, decoded offline. */
function decodeCircleHubPubkey(hubString: string): string {
  try {
    return decodeCircleHubConnection(hubString.trim()).walletPubkey
  } catch (err) {
    throw new CashkitError('invalid_input', `not a circlehub1 connection string: ${(err as Error).message}`, { reason: 'connection_invalid', cause: err })
  }
}

async function recoverWithKey(ctx: Ctx, hubString: string, newConnectionSecret: string, o: RecoverOptions): Promise<RecoverResult> {
  let key
  try {
    key = connectionKeyFromSecret(newConnectionSecret.trim())
  } catch (err) {
    throw new CashkitError('invalid_input', `the new connection secret is not a valid key: ${(err as Error).message}`, { cause: err })
  }
  const signer = await ctx.requireSigner()
  const hub = await connect(ctx, hubString, { confirmUnverified: unverifiedAnswer(ctx.confirmations, o.confirmUnverified), purpose: 'lookup' })
  const hubPubkey = hub.connection.walletPubkey
  let out
  try {
    out = await hub.lookupJoin(signer, key.pubkey, ctx.nowSeconds() - 1)
  } catch (err) {
    throw connectError(err)
  }
  if (out.state === 'error' && out.error !== undefined) throw fromWalletError(new WalletError('cash_lookup', out.error.code, out.error.message ?? ''))
  const v = out.state === 'result' ? out.value : undefined
  if (v === undefined) throw new CashkitError('network', 'the Hub did not answer the recovery lookup; nothing changed, so asking again is safe', { reason: 'lookup_unanswered' })
  if (v.status === 'pending') return { state: 'pending', retryAt: v.retryAfter ?? ctx.nowSeconds() }
  if (v.status !== 'done') return { state: 'not_found' }
  let d: CircleWalletDetails
  try {
    d = await parseCreateCircleWalletResult(decodeLookupDone(v.result).result, { signer, hubPubkey, connectionPubkey: key.pubkey })
  } catch (err) {
    throw new CashkitError('invalid_input', `the recovered wallet details do not check out: ${(err as Error).message}`, { reason: 'lookup_undecodable', cause: err })
  }
  const secret = await ctx.seal(key.secret)
  const hubConnection = await ctx.seal(hubString.trim())
  const row = await ctx.commit(async (t) => {
    const conns = await t.list('connections')
    // The same wallet held here takes the new key; another wallet of this circle (another identity's, or an older one) stays as it is.
    const held = conns.find((c) => c.kind === 'circle_wallet' && c.circle?.hubPubkey === hubPubkey && c.walletPubkey === d.walletPubkey)
    if (held !== undefined) {
      const { rotation: _r, frozen: _f, moved: _m, otherRotation: _o, ...rest } = held
      const next: Connection = { ...rest, secret, relays: d.relays, circle: { ...held.circle!, connectionPubkey: key.pubkey }, version: held.version + 1 }
      await t.put('connections', next, held.version)
      return next
    }
    const name = o.name ?? suggestName(conns.map((c) => c.id), 'circle', hub.connection.label)
    if (conns.some((c) => c.id === name)) throw new CashkitError('exists', `a connection named "${name}" already exists`, { input: name })
    const makeDefault = o.makeDefault === true || !conns.some(isLightning)
    if (makeDefault) for (const c of conns.filter((x) => x.isDefault)) await t.put('connections', { ...c, isDefault: false, version: c.version + 1 }, c.version)
    const circle: CircleDetailsRow = {
      hubPubkey,
      hubIdentity: hub.connection.hubIdentity,
      hubLabel: hub.connection.label,
      hubConnection,
      memberPubkey: signer.pubkey,
      connectionPubkey: key.pubkey,
      maxAmount: d.maxAmount,
      maxReceive: d.maxReceive,
      expiresAt: d.expiresAt,
      feesPpm: d.feesPpm,
      dustThresholdMillis: d.dustThresholdMillis,
      ...(d.rotationDelaySecs !== undefined && { rotationDelaySecs: d.rotationDelaySecs }),
      budgetRenewal: d.budgetRenewal,
      // The join's own proof time is not in the details: this is when this device took the wallet.
      createdAt: ctx.nowSeconds(),
    }
    const r: Connection = { id: name, kind: 'circle_wallet', isDefault: makeDefault, walletPubkey: d.walletPubkey, relays: d.relays, secret, circle, version: 1 }
    await t.put('connections', r, 0)
    return r
  })
  // The wallet is held under the new key now: its stored rotate key is no longer needed.
  await ctx.commit(async (t) => {
    const pr = await t.get('pendingRecoveries', d.walletPubkey)
    if (pr !== undefined && pr.newConnectionPubkey === key.pubkey) await t.delete('pendingRecoveries', d.walletPubkey)
  })
  return { state: 'done', wallet: joinResult(row, d, hub) }
}

export interface AdoptOptions {
  /** The name for the wallet here (default: from the circle's label). */
  readonly name?: string
  readonly makeDefault?: boolean
  /** Asked once for a `circlehub1` whose signature does not verify. */
  readonly confirmUnverified?: (view: HubView) => Promise<boolean>
  /**
   * A rotation another of the member's devices asked for and that may still be
   * pending (the app tracks it, e.g. in its own synced record): the new key's
   * pubkey and, when known, its `completes_at`. Adopt then sends nothing by the
   * old key, and the stored wallet refuses every old-key request (`refresh`,
   * `delete`, `lightning`, `circles.client`; `balance` shows its cached figure)
   * with `rotation_pending` while the hint holds (`otherRotationHolds`): until
   * the rotation's `rotation_cancelled` or `rotation_completed`, or until it is
   * due and the wallet is marked moved.
   */
  readonly pendingRotation?: { readonly newConnectionPubkey: string; readonly completesAt?: number }
}

/**
 * Stores, on another of the member's devices, a Circle Wallet joined
 * elsewhere (NIP-CW §Pairing Connection: the member keeps the secret it
 * generated): from the circle's `circlehub1` and the member's connection
 * secret, using only the Hub's answers. The join lookup, signed by this
 * identity (the join's `pubkey`) and naming the secret's connection key,
 * returns the join's own `encrypted_details` (wallet pubkey, relays, terms);
 * then the wallet's `get_info` over that key shows the key is still its own
 * (`FROZEN` stores it frozen). The row is stored as a join stores it. Nothing
 * is joined and no member request is made.
 *
 * Refused: a secret that is not a key, or a key the Hub holds no join for
 * under this identity (`invalid_input`, `secret_mismatch`); the new key of a
 * rotation still pending (`rotation_pending`: `recover` takes it once
 * completed); a wallet or connection already held here (`exists`).
 *
 * The wallet's `get_info` is an old-key request, which cancels a pending
 * rotation (NIP-CW §Recovering a Lost Connection): an app MUST NOT adopt
 * while a rotation it started elsewhere is pending without passing
 * `pendingRotation`, which skips that call and keeps the wallet's
 * old-key requests refused here.
 */
export async function adoptCircle(ctx: Ctx, hubString: string, secret: string, o: AdoptOptions = {}): Promise<JoinResult> {
  if (sniff(hubString.trim()) !== 'circlehub') throw new CashkitError('invalid_input', 'not a circlehub1 connection string', { reason: 'connection_invalid' })
  const s = secret.trim()
  if (!/^[0-9a-f]{64}$/.test(s)) throw new CashkitError('invalid_input', 'a connection secret is 64 lowercase hex', { reason: 'secret_mismatch' })
  let key
  try {
    key = connectionKeyFromSecret(s)
  } catch (err) {
    throw new CashkitError('invalid_input', `the connection secret is not a valid key: ${(err as Error).message}`, { reason: 'secret_mismatch', cause: err })
  }
  const pr = o.pendingRotation
  if (pr !== undefined && (!/^[0-9a-f]{64}$/.test(pr.newConnectionPubkey) || pr.newConnectionPubkey === key.pubkey || (pr.completesAt !== undefined && !Number.isSafeInteger(pr.completesAt)))) {
    throw new CashkitError('invalid_input', 'pendingRotation names a new connection pubkey (64 hex, not the adopted key) and an integer completesAt', { reason: 'invalid_rotation' })
  }
  const signer = await ctx.requireSigner()
  const existing = await ctx.read((t) => t.list('connections'))
  if (existing.some((c) => c.kind === 'circle_wallet' && c.circle?.connectionPubkey === key.pubkey)) throw new CashkitError('exists', 'this Circle Wallet is already held here', { reason: 'wallet_exists' })
  if (o.name !== undefined && existing.some((c) => c.id === o.name)) throw new CashkitError('exists', `a connection named "${o.name}" already exists`, { input: o.name })
  const hub = await connect(ctx, hubString, { confirmUnverified: unverifiedAnswer(ctx.confirmations, o.confirmUnverified), purpose: 'lookup' })
  const hubPubkey = hub.connection.walletPubkey
  let out
  try {
    // NIP-CW §Lost Join Reply: the record is matched on (signer, connection_pubkey) and kept while the
    // wallet exists, so any deadline finds it; a past one makes a Hub with no record answer `unknown` at once.
    out = await hub.lookupJoin(signer, key.pubkey, ctx.nowSeconds() - 1)
  } catch (err) {
    throw connectError(err)
  }
  if (out.state === 'error' && out.error !== undefined) throw fromWalletError(new WalletError('cash_lookup', out.error.code, out.error.message ?? ''))
  const v = out.state === 'result' ? out.value : undefined
  if (v === undefined) throw new CashkitError('network', 'the Hub did not answer the join lookup; nothing changed, so asking again is safe', { reason: 'lookup_unanswered' })
  if (v.status === 'pending') throw new CashkitError('usage', 'this key is the new key of a rotation still pending: circles.recover takes the wallet once it completes', { reason: 'rotation_pending' })
  if (v.status !== 'done') throw new CashkitError('invalid_input', 'this circle holds no wallet joined by this identity with this connection secret', { reason: 'secret_mismatch' })
  let d: CircleWalletDetails
  try {
    d = await parseCreateCircleWalletResult(decodeLookupDone(v.result).result, { signer, hubPubkey, connectionPubkey: key.pubkey })
  } catch (err) {
    throw new CashkitError('invalid_input', `the wallet details do not check out: ${(err as Error).message}`, { reason: 'lookup_undecodable', cause: err })
  }
  let frozen = false
  if (pr === undefined) {
    // The wallet itself answers this key: a key a completed rotation replaced is refused here.
    try {
      await new CircleWalletClient(ctx.clientDeps, { walletPubkey: d.walletPubkey, relays: d.relays, secret: s }).getInfo()
    } catch (err) {
      if (err instanceof WalletError && err.walletCode === 'FROZEN') frozen = true
      else if (err instanceof WalletError) throw new CashkitError('invalid_input', `the wallet does not answer this connection secret (${err.walletCode}): a rotation may have moved it to another key`, { reason: 'secret_mismatch', nwcCode: err.walletCode, cause: err })
      else throw connectError(err)
    }
  }
  const name = o.name ?? suggestName(existing.map((c) => c.id), 'circle', hub.connection.label)
  const saved = await addCircleWallet(
    ctx,
    {
      id: key.pubkey,
      name,
      makeDefault: o.makeDefault === true,
      hubLabel: hub.connection.label,
      hubPubkey,
      signerPubkey: signer.pubkey,
      // The join's own proof time is not in the details: this is when this device took the wallet.
      proofCreatedAt: ctx.nowSeconds(),
      connectionSecret: await ctx.seal(s),
      hubConnection: await ctx.seal(hubString.trim()),
    },
    d,
    hub.connection.hubIdentity,
    undefined,
    { adopt: { frozen, ...(pr !== undefined && { otherRotation: { newConnectionPubkey: pr.newConnectionPubkey, ...(pr.completesAt !== undefined && { completesAt: pr.completesAt }), at: ctx.nowSeconds() } }) } },
  )
  return joinResult(saved.row, d, hub)
}

/**
 * Checks a `circlehub1` string for `connections.add`: decoded (a URI or any
 * other form is `connection_invalid`), its signature checked, its Hub's
 * `get_info` read and matched with TLV 4 and TLV 6 (`connection_mismatch`),
 * and an unverified one confirmed (`connection_unverified`). Nothing is
 * signed, sent or joined: a held string serves the lookups of a join made
 * through another string of the same circle.
 */
export async function verifyCircleHubString(ctx: Ctx, value: string, confirmUnverified?: (v: HubView) => Promise<boolean>): Promise<{ view: HubView; hubPubkey: string; confirmed: boolean }> {
  const s = value.trim()
  if (sniff(s) !== 'circlehub') throw new CashkitError('invalid_input', 'not a circlehub1 connection string (a URI form is never accepted)', { reason: 'connection_invalid' })
  let view: HubView
  try {
    view = await inspectConnection(ctx.clientDeps, s, { online: true })
  } catch (err) {
    throw connectError(err)
  }
  if (view.online !== 'pass') throw new CashkitError('invalid_input', "this Circle Wallet Hub's get_info does not match its connection string", { reason: 'connection_mismatch' })
  if (!view.verified && (confirmUnverified === undefined || !(await confirmUnverified(view)))) {
    throw new CashkitError('auth', "this connection string's signature does not verify, and it was not confirmed", { reason: 'connection_unverified' })
  }
  return { view, hubPubkey: view.connectionPubkey, confirmed: !view.verified }
}

/** A stored Circle Wallet connection by name. */
export async function circleRow(ctx: Ctx, name: string): Promise<Connection & { circle: CircleDetailsRow; secret: Sealed; walletPubkey: string; relays: readonly string[] }> {
  const c = await ctx.read((t) => t.get('connections', name))
  if (c === undefined) throw new CashkitError('not_found', `no connection named "${name}"`, { input: name })
  if (c.kind !== 'circle_wallet' || c.circle === undefined || c.secret === undefined || c.walletPubkey === undefined || c.relays === undefined) throw new CashkitError('usage', `"${name}" is not a circle wallet`, { input: name })
  return c as Connection & { circle: CircleDetailsRow; secret: Sealed; walletPubkey: string; relays: readonly string[] }
}

/**
 * The member's own client for a stored Circle Wallet. A frozen wallet attempts no payment. Every
 * call it makes is an old-key request, so it is refused (`rotation_pending`) while a rotation this
 * device or another asked for is pending; the check is made when the client is taken.
 */
export async function circleWalletClient(ctx: Ctx, name: string): Promise<CircleWalletClient> {
  const c = await circleRow(ctx, name)
  refuseWhileRotating(ctx, c)
  return openCircleClient(ctx, c)
}

async function openCircleClient(ctx: Ctx, c: { walletPubkey: string; relays: readonly string[]; secret: Sealed }): Promise<CircleWalletClient> {
  return new CircleWalletClient(ctx.clientDeps, { walletPubkey: c.walletPubkey, relays: c.relays, secret: await ctx.open(c.secret) })
}

export function circleView(c: Connection & { circle: CircleDetailsRow; walletPubkey: string }): CircleView {
  const d = c.circle
  return {
    name: c.id,
    hubPubkey: d.hubPubkey,
    hubLabel: d.hubLabel,
    walletPubkey: c.walletPubkey,
    connectionPubkey: d.connectionPubkey,
    maxAmount: d.maxAmount,
    maxReceive: d.maxReceive,
    expiresAt: d.expiresAt,
    feesPpm: d.feesPpm,
    dustThresholdMillis: d.dustThresholdMillis,
    budgetRenewal: d.budgetRenewal,
    rotatable: d.rotationDelaySecs !== undefined,
    ...(d.rotationDelaySecs !== undefined && { rotationDelaySecs: d.rotationDelaySecs }),
    frozen: c.frozen === true,
    moved: c.moved === true,
    ...(c.rotation !== undefined && { rotation: { newConnectionPubkey: c.rotation.newConnectionPubkey, ...(c.rotation.completesAt !== undefined && { completesAt: c.rotation.completesAt }), since: c.rotation.requestedAt } }),
    ...(c.rotation === undefined && c.otherRotation !== undefined && { rotation: { newConnectionPubkey: c.otherRotation.newConnectionPubkey, ...(c.otherRotation.completesAt !== undefined && { completesAt: c.otherRotation.completesAt }), since: c.otherRotation.at, elsewhere: true as const } }),
  }
}

/**
 * A member request for the host to submit (cashkit never sends it): signed
 * by the join's key; a `rotate` generates the new connection key and stores
 * its secret sealed first. A wallet that cannot be rotated takes none.
 */
export async function memberRequest(ctx: Ctx, name: string, action: MemberAction): Promise<NostrEvent> {
  const c = await circleRow(ctx, name)
  if (c.circle.rotationDelaySecs === undefined) throw new CashkitError('usage', 'this circle does not serve member requests for this wallet: it cannot be rotated, frozen or unfrozen', { reason: 'rotation_not_served' })
  const signer = await ctx.requireSigner()
  if (signer.pubkey !== c.circle.memberPubkey) throw new CashkitError('auth', 'a member request must be signed by the key that joined', { reason: 'not_the_member' })
  let newKey: { pubkey: string; secret: string } | undefined
  if (action === 'rotate') {
    newKey = newConnectionKey(ctx)
    const sealed = await ctx.seal(newKey.secret)
    const requestedAt = ctx.nowSeconds()
    await ctx.commit(async (t) => {
      const cur = (await t.get('connections', name))!
      await t.put('connections', { ...cur, rotation: { newConnectionPubkey: newKey!.pubkey, newSecret: sealed, requestedAt }, version: cur.version + 1 }, cur.version)
    })
  }
  return buildMemberRequest(signer, { hubPubkey: c.circle.hubPubkey, action, walletPubkey: c.walletPubkey, ...(newKey !== undefined && { newConnectionPubkey: newKey.pubkey }), now: ctx.nowSeconds() })
}

/** A member request for a wallet this device does not hold, and a rotate's new key for `circles.recover`. */
export interface MemberRequestForResult {
  readonly event: NostrEvent
  /**
   * rotate only: the new key's secret, for `circles.recover` once the
   * rotation completes. Also stored, sealed, on this device (and in its
   * backups), so `circles.recover(hub)` finds it without being passed it.
   */
  readonly newConnectionSecret?: string
}

/** A rotate key `memberRequestFor` stored for `circles.recover` (its secret stays sealed in the store). */
export interface PendingRecoveryView {
  readonly hubPubkey: string
  readonly walletPubkey: string
  readonly newConnectionPubkey: string
  /** When the rotate was asked for (unix seconds). */
  readonly at: number
}

/**
 * A member request for a wallet named by its circle's `circlehub1` and its
 * `wallet_pubkey` (NIP-CW §Recovering a Lost Connection): the case of a
 * member who lost the device that held the connection, on a new device with
 * the same identity. The string is checked online first; the request is
 * signed by this identity, which must be the join's. A wallet this device
 * holds goes through `memberRequest` (its rotate key is stored, not
 * returned). The host submits the event; `circles.recover(hub,
 * newConnectionSecret)` takes the wallet once the rotation completes.
 */
export async function memberRequestFor(ctx: Ctx, hubString: string, walletPubkey: string, action: MemberAction, o: { confirmUnverified?: (v: HubView) => Promise<boolean> } = {}): Promise<MemberRequestForResult> {
  if (!/^[0-9a-f]{64}$/.test(walletPubkey)) throw new CashkitError('invalid_input', 'wallet_pubkey must be 64 lowercase hex characters', { input: walletPubkey })
  if (!['rotate', 'freeze', 'unfreeze'].includes(action)) throw new CashkitError('invalid_input', `unknown member request action "${String(action)}"`)
  const { hubPubkey } = await verifyCircleHubString(ctx, hubString, unverifiedAnswer(ctx.confirmations, o.confirmUnverified))
  const held = (await ctx.read((t) => t.list('connections'))).find((c) => c.kind === 'circle_wallet' && c.circle?.hubPubkey === hubPubkey && c.walletPubkey === walletPubkey && c.moved !== true)
  if (held !== undefined) return { event: await memberRequest(ctx, held.id, action) }
  const signer = await ctx.requireSigner()
  const newKey = action === 'rotate' ? newConnectionKey(ctx) : undefined
  if (newKey !== undefined) {
    // Stored, sealed, before the request leaves: a host that loses the returned secret can still recover.
    const newSecret = await ctx.seal(newKey.secret)
    const requestedAt = ctx.nowSeconds()
    await ctx.commit(async (t) => {
      const cur = await t.get('pendingRecoveries', walletPubkey)
      await t.put('pendingRecoveries', { id: walletPubkey, hubPubkey, newConnectionPubkey: newKey.pubkey, newSecret, requestedAt, version: (cur?.version ?? 0) + 1 }, cur?.version ?? 0)
    })
  }
  const event = await buildMemberRequest(signer, { hubPubkey, action, walletPubkey, ...(newKey !== undefined && { newConnectionPubkey: newKey.pubkey }), now: ctx.nowSeconds() })
  return { event, ...(newKey !== undefined && { newConnectionSecret: newKey.secret }) }
}

export type CircleNotification =
  | { readonly notification_type: 'rotation_pending'; readonly notification: { readonly connection_pubkey: string; readonly completes_at: number } }
  | { readonly notification_type: 'rotation_cancelled' | 'rotation_completed'; readonly notification: { readonly connection_pubkey: string } }
  | { readonly notification_type: 'wallet_frozen'; readonly notification: Record<string, never> }

/** What a notification means for the member, as an event for the app. */
export type CircleAlert = 'rotation_alert' | 'rotation_cancelled' | 'rotation_completed' | 'frozen_alert' | 'ignored'

/**
 * Applies a NIP-47 notification a Circle Wallet's key received.
 * `rotation_pending` records the pending rotation and asks the app whether
 * the member asked for it (any request by the old key cancels it);
 * `rotation_completed` switches to the stored new key; `wallet_frozen` marks
 * the wallet frozen until an unfreeze succeeds or a rotation completes.
 */
export async function applyCircleNotification(ctx: Ctx, name: string, n: CircleNotification): Promise<CircleAlert> {
  const c = await circleRow(ctx, name)
  const put = (f: (x: Connection) => Connection) =>
    ctx.commit(async (t) => {
      const cur = (await t.get('connections', name))!
      await t.put('connections', { ...f(cur), version: cur.version + 1 }, cur.version)
    })
  switch (n.notification_type) {
    case 'rotation_pending': {
      const mine = c.rotation?.newConnectionPubkey === n.notification.connection_pubkey
      // A rotation another of the member's devices asked for (told at adopt) is the member's too: no alert.
      const theirs = !mine && c.otherRotation?.newConnectionPubkey === n.notification.connection_pubkey
      await put((x) => ({
        ...x,
        ...(mine && x.rotation !== undefined ? { rotation: { ...x.rotation, completesAt: n.notification.completes_at } } : {}),
        ...(theirs && x.otherRotation !== undefined ? { otherRotation: { ...x.otherRotation, completesAt: n.notification.completes_at } } : {}),
      }))
      if (theirs) return 'rotation_alert'
      ctx.emit({ op: 'circle', phase: 'rotation_alert', id: name })
      if (!mine) ctx.confirmations.notify({ type: 'rotationAlert', name })
      return 'rotation_alert'
    }
    case 'rotation_cancelled':
      if (c.otherRotation?.newConnectionPubkey === n.notification.connection_pubkey) {
        await put((x) => {
          const { otherRotation: _o, ...rest } = x
          return rest as Connection
        })
        return 'rotation_cancelled'
      }
      // Only the cancellation of the rotation this device asked for drops its new key; a late one for an earlier
      // rotation says nothing about the pending one.
      if (c.rotation === undefined || c.rotation.newConnectionPubkey !== n.notification.connection_pubkey) return 'ignored'
      await put((x) => {
        if (x.rotation?.newConnectionPubkey !== n.notification.connection_pubkey) return x
        const { rotation: _r, ...rest } = x
        return rest as Connection
      })
      return 'rotation_cancelled'
    case 'rotation_completed': {
      if (c.rotation === undefined && c.otherRotation?.newConnectionPubkey === n.notification.connection_pubkey) {
        // Another device's rotation completed: the wallet is held under a key this device does not hold.
        await put((x) => {
          const { otherRotation: _o, ...rest } = x
          return { ...rest, moved: true } as Connection
        })
        return 'rotation_completed'
      }
      if (c.rotation?.newConnectionPubkey !== n.notification.connection_pubkey) return 'ignored'
      const r = c.rotation
      await put((x) => {
        const { rotation: _r, frozen: _f, ...rest } = x
        return { ...rest, secret: r.newSecret, circle: { ...x.circle!, connectionPubkey: r.newConnectionPubkey } } as Connection
      })
      return 'rotation_completed'
    }
    case 'wallet_frozen':
      await put((x) => ({ ...x, frozen: true }))
      ctx.emit({ op: 'circle', phase: 'frozen_alert', id: name })
      ctx.confirmations.notify({ type: 'walletFrozen', name })
      return 'frozen_alert'
    default:
      return 'ignored'
  }
}

/** Margin past `at + rotationDelaySecs` for an `otherRotation` hint with no known `completes_at`: clock skew and the gap between the request and adopt. */
const OTHER_ROTATION_MARGIN_SECS = 3600

/**
 * Whether another device's pending rotation still forbids old-key requests here. Once its
 * `completes_at` has passed, an old-key request can no longer cancel it (it is decided either way).
 * With no `completes_at` seen, the hint holds until `at` plus the wallet's own
 * `rotationDelaySecs` (the Hub's delay, fixed by the join details; the rotation was asked for no
 * later than `at`) plus a margin. With no delay known either, it holds until it is dropped
 * (`rotation_cancelled`, `rotation_completed`, moved, or recover), never on a guess.
 */
export function otherRotationHolds(c: Connection, now: number): boolean {
  const r = c.otherRotation
  if (r === undefined) return false
  if (r.completesAt !== undefined) return now < r.completesAt
  const delay = c.circle?.rotationDelaySecs
  return delay === undefined || now < r.at + delay + OTHER_ROTATION_MARGIN_SECS
}

/** Whether any rotation (this device's, or another's still holding) forbids old-key requests on this connection. */
export function rotationHolds(c: Connection, now: number): boolean {
  return c.rotation !== undefined || otherRotationHolds(c, now)
}

/** Refuses (`rotation_pending`) while a rotation forbids old-key requests: any request by the old key would cancel it (NIP-CW §Recovering a Lost Connection). */
export function refuseWhileRotating(ctx: Ctx, c: Connection): void {
  if (!rotationHolds(c, ctx.nowSeconds())) return
  throw new CashkitError('usage', `a rotation ${c.rotation !== undefined ? 'this device' : 'another of your devices'} asked for is pending: any request by the old key would cancel it`, { reason: 'rotation_pending', input: c.id })
}

/**
 * A device holding only the old key learns of a completed rotation by its
 * absence: once now ≥ `completes_at` with no cancellation seen, the
 * connection is marked moved (recover on the device that holds the new key).
 */
export async function markMovedIfDue(ctx: Ctx, name: string, completesAt: number): Promise<boolean> {
  if (ctx.nowSeconds() < completesAt) return false
  const c = await circleRow(ctx, name)
  if (c.rotation !== undefined) return false
  await ctx.commit(async (t) => {
    const cur = (await t.get('connections', name))!
    const { otherRotation: _o, ...rest } = cur
    await t.put('connections', { ...rest, moved: true, version: cur.version + 1 } as Connection, cur.version)
  })
  return true
}

/** Reads a NIP-47 notification as one of NIP-CW's, or undefined for any other (a payment notice, a malformed one). */
export function circleNotification(n: { readonly type: string; readonly notification: Readonly<Record<string, unknown>> }): CircleNotification | undefined {
  const key = n.notification['connection_pubkey']
  const okKey = typeof key === 'string' && /^[0-9a-f]{64}$/.test(key)
  switch (n.type) {
    case 'rotation_pending': {
      const at = n.notification['completes_at']
      return okKey && typeof at === 'number' && Number.isSafeInteger(at) ? { notification_type: 'rotation_pending', notification: { connection_pubkey: key, completes_at: at } } : undefined
    }
    case 'rotation_cancelled':
    case 'rotation_completed':
      return okKey ? { notification_type: n.type, notification: { connection_pubkey: key } } : undefined
    case 'wallet_frozen':
      return { notification_type: 'wallet_frozen', notification: {} }
    default:
      return undefined
  }
}

/** When this device's pending rotation should have an outcome: its `completes_at`, or with none seen, the request time plus the wallet's delay and a margin (the Hub accepted it no earlier). Undefined with no rotation, or no delay known. */
export function ownRotationDueAt(c: Connection): number | undefined {
  const r = c.rotation
  if (r === undefined) return undefined
  if (r.completesAt !== undefined) return r.completesAt
  const delay = c.circle?.rotationDelaySecs
  return delay === undefined ? undefined : r.requestedAt + delay + OTHER_ROTATION_MARGIN_SECS
}

export type RotationSettlement =
  | { readonly state: 'none' | 'completed' | 'cancelled' }
  | { readonly state: 'pending'; readonly retryAt: number }

/** Drops this device's record of the rotation to `newConnectionPubkey`, if it is still the one held. */
async function dropOwnRotation(ctx: Ctx, name: string, newConnectionPubkey: string): Promise<void> {
  await ctx.commit(async (t) => {
    const cur = await t.get('connections', name)
    if (cur?.rotation?.newConnectionPubkey !== newConnectionPubkey) return
    const { rotation: _r, ...rest } = cur
    await t.put('connections', { ...rest, version: cur.version + 1 } as Connection, cur.version)
  })
}

/**
 * Asks the Hub how this device's pending rotation ended, for when its notification was missed
 * (NIP-47 notifications are ephemeral: no relay keeps one for a device that was not listening).
 * The join lookup on the new key (NIP-CW §Recovering the details after a rotation) is signed by
 * the member, not the old key, so asking cancels nothing. `done`: the new key is installed, as
 * `recover` does (`completed`). `pending`: retry at the Hub's `retry_after`. No rotation installed
 * the new key: the old key is still the wallet's, so the local rotation is dropped (`cancelled`),
 * whether the Hub cancelled it or never received the request. A request submitted after that is
 * cancelled by the old key's next request, as any rotation is.
 */
export async function settleOwnRotation(ctx: Ctx, name: string, o: RecoverOptions = {}): Promise<RotationSettlement> {
  const c = await circleRow(ctx, name)
  const r = c.rotation
  if (r === undefined) return { state: 'none' }
  const res = await recoverWithKey(ctx, await ctx.open(c.circle.hubConnection), await ctx.open(r.newSecret), o)
  if (res.state === 'done') return { state: 'completed' }
  if (res.state === 'pending') return { state: 'pending', retryAt: res.retryAt }
  await dropOwnRotation(ctx, name, r.newConnectionPubkey)
  return { state: 'cancelled' }
}

/**
 * Cancels the rotation this device asked for. One the Hub never received, or already cancelled,
 * is only dropped here. A pending one is cancelled the way NIP-CW defines: one request by the old
 * key (`get_balance`), which the Hub serves and answers with `rotation_cancelled`. Refused
 * (`rotation_completed`) once it has completed, and (`frozen`) while the wallet is frozen, since a
 * frozen key's request cancels nothing.
 */
export async function cancelOwnRotation(ctx: Ctx, name: string, o: RecoverOptions = {}): Promise<CircleView> {
  const c = await circleRow(ctx, name)
  const r = c.rotation
  if (r === undefined) throw new CashkitError('usage', 'this device has no pending rotation for this wallet', { reason: 'no_rotation', input: name })
  const s = await settleOwnRotation(ctx, name, o)
  if (s.state === 'completed') throw new CashkitError('conflict', 'the rotation has already completed: the wallet uses the new key now', { reason: 'rotation_completed', input: name })
  if (s.state === 'pending') {
    if (c.frozen === true) throw new CashkitError('usage', 'this circle wallet is frozen: a frozen key cancels nothing, so the rotation stays pending', { reason: 'frozen', input: name })
    const v = await refreshCircle(ctx, name, { cancelRotation: true })
    if (v.frozen) throw new CashkitError('usage', 'this circle wallet is frozen: a frozen key cancels nothing, so the rotation stays pending', { reason: 'frozen', input: name })
    await dropOwnRotation(ctx, name, r.newConnectionPubkey)
  }
  return circleView(await circleRow(ctx, name))
}

/** How long the watch waits before asking again when a settle could not reach the Hub. */
const SETTLE_RETRY_SECS = 300

export interface WatchCircleOptions {
  /** Called after each NIP-CW notification is applied. */
  readonly onAlert?: (alert: CircleAlert, n: CircleNotification) => void
}

/**
 * Listens for a Circle Wallet's NIP-CW notifications and applies each
 * (NIP-CW §Recovering a Lost Connection): on the current key, and, while a
 * rotation this device asked for is pending, on the new key too, since
 * `rotation_completed` goes to the new key only. Subscribing sends the Hub
 * nothing, so it never cancels a pending rotation. A rotation this device
 * did not ask for marks the connection moved once its `completes_at` passes
 * with no cancellation seen. Returns the stop.
 */
export async function watchCircle(ctx: Ctx, name: string, o: WatchCircleOptions = {}): Promise<() => void> {
  let stopped = false
  // One subscription per key, kept across rearms: a relay that stores
  // notifications would otherwise replay them to a fresh one.
  const subs = new Map<string, () => void>()
  let foreignTimer: ReturnType<typeof setTimeout> | undefined
  let dueTimer: ReturnType<typeof setTimeout> | undefined
  let dueFor: string | undefined
  const unsubscribe = (keep: ReadonlySet<string> = new Set()) => {
    for (const [k, s] of subs) {
      if (keep.has(k)) continue
      s()
      subs.delete(k)
    }
  }
  let queue: Promise<void> = Promise.resolve()
  const arm = async (): Promise<void> => {
    if (stopped) return unsubscribe()
    const c = await circleRow(ctx, name).catch(() => undefined)
    if (c === undefined) return unsubscribe() // deleted meanwhile
    const keys = [await ctx.open(c.secret)]
    if (c.rotation !== undefined) keys.push(await ctx.open(c.rotation.newSecret))
    unsubscribe(new Set(keys))
    scheduleSettle(c)
    for (const secret of keys) {
      if (subs.has(secret)) continue
      const client = new NwcClient(ctx.clientDeps, { walletPubkey: c.walletPubkey, relays: c.relays, secret, extra: {} })
      subs.set(
        secret,
        client.notifications((raw) => (queue = queue.then(() => handle(raw)).catch(() => undefined))),
      )
    }
  }
  // A missed rotation_completed or rotation_cancelled would leave this device's rotation pending
  // for good: once it is due, ask the Hub (settleOwnRotation), and again at its retry_after.
  const scheduleSettle = (c: Connection, at = ownRotationDueAt(c)): void => {
    const key = c.rotation?.newConnectionPubkey
    if (key === dueFor && (at === undefined || dueTimer !== undefined)) return
    if (dueTimer !== undefined) clearTimeout(dueTimer)
    dueTimer = undefined
    dueFor = key
    if (key === undefined || at === undefined) return
    dueTimer = setTimeout(() => {
      dueTimer = undefined
      queue = queue.then(() => settleDue(key)).catch(() => undefined)
    }, Math.max(0, at * 1000 - ctx.nowSeconds() * 1000 + 1000))
  }
  const settleDue = async (key: string): Promise<void> => {
    if (stopped) return
    const c = await circleRow(ctx, name).catch(() => undefined)
    if (c?.rotation?.newConnectionPubkey !== key) return
    let s: RotationSettlement
    try {
      s = await settleOwnRotation(ctx, name)
    } catch {
      return scheduleSettle(c, ctx.nowSeconds() + SETTLE_RETRY_SECS)
    }
    if (s.state === 'pending') return scheduleSettle(c, s.retryAt)
    dueFor = undefined
    await arm()
    if (s.state === 'completed') o.onAlert?.('rotation_completed', { notification_type: 'rotation_completed', notification: { connection_pubkey: key } })
    else if (s.state === 'cancelled') o.onAlert?.('rotation_cancelled', { notification_type: 'rotation_cancelled', notification: { connection_pubkey: key } })
  }
  const handle = async (raw: { readonly type: string; readonly notification: Readonly<Record<string, unknown>> }): Promise<void> => {
    if (stopped) return
    const n = circleNotification(raw)
    if (n === undefined) return
    const before = await circleRow(ctx, name).catch(() => undefined)
    if (before === undefined) return
    const alert = await applyCircleNotification(ctx, name, n)
    if (n.notification_type === 'rotation_pending' && before.rotation?.newConnectionPubkey !== n.notification.connection_pubkey) {
      if (foreignTimer !== undefined) clearTimeout(foreignTimer)
      const at = n.notification.completes_at
      foreignTimer = setTimeout(() => void markMovedIfDue(ctx, name, at).catch(() => undefined), Math.max(0, at * 1000 - ctx.nowSeconds() * 1000 + 1000))
    }
    if (n.notification_type === 'rotation_cancelled' && foreignTimer !== undefined) {
      clearTimeout(foreignTimer)
      foreignTimer = undefined
    }
    // The keys to listen on change with a rotation (one asked for after the watch began included): rearm.
    await arm()
    o.onAlert?.(alert, n)
  }
  await circleRow(ctx, name)
  await arm()
  return () => {
    stopped = true
    if (foreignTimer !== undefined) clearTimeout(foreignTimer)
    if (dueTimer !== undefined) clearTimeout(dueTimer)
    unsubscribe()
  }
}

export interface RefreshCircleOptions {
  /** Sends even while a rotation this device asked for is pending, which cancels it (any request by the old key does). */
  readonly cancelRotation?: boolean
}

/**
 * Asks the Hub whether the wallet is frozen (NIP-CW §Recovering a Lost
 * Connection, Freezing): one `get_balance` over the current key, past the
 * local frozen gate. `FROZEN` keeps or marks it frozen; an answer lifts the
 * local mark (an `unfreeze` has no notification). A frozen key's request
 * cancels nothing, but an unfrozen one's cancels a pending rotation: while
 * one this device asked for is pending it is refused (`rotation_pending`)
 * unless `cancelRotation` is set.
 */
export async function refreshCircle(ctx: Ctx, name: string, o: RefreshCircleOptions = {}): Promise<CircleView> {
  const c = await circleRow(ctx, name)
  if (o.cancelRotation !== true) refuseWhileRotating(ctx, c)
  const client = await openCircleClient(ctx, c)
  let frozen: boolean
  try {
    await client.getBalance()
    frozen = false
  } catch (err) {
    if (err instanceof WalletError && err.walletCode === 'FROZEN') frozen = true
    else throw connectError(err)
  }
  const row = await ctx.commit(async (t) => {
    const cur = (await t.get('connections', name))!
    if ((cur.frozen === true) === frozen) return cur
    const { frozen: _f, ...rest } = cur
    const next = { ...rest, ...(frozen && { frozen: true }), version: cur.version + 1 } as Connection
    await t.put('connections', next, cur.version)
    return next
  })
  return circleView(row as Parameters<typeof circleView>[0])
}

/**
 * Deletes the member's Circle Wallet: refused locally while it holds more
 * than its dust threshold; `confirmDelete({dust})` must resolve true (the
 * dust goes to the host). The connection is removed once the Hub agrees.
 */
export async function deleteCircleWallet(ctx: Ctx, name: string, confirmDelete?: (x: { dust: bigint }) => Promise<boolean>): Promise<void> {
  const c = await circleRow(ctx, name)
  // NIP-CW §Recovering a Lost Connection: any request by the old key cancels a pending rotation,
  // and the balance read below is one. refreshCircle guards the same way.
  refuseWhileRotating(ctx, c)
  const client = await openCircleClient(ctx, c)
  const balance = await client.getBalance()
  if (balance > c.circle.dustThresholdMillis) throw new CashkitError('usage', `this wallet still holds ${balance} millis, more than its dust threshold of ${c.circle.dustThresholdMillis}: pay it out first`, { reason: 'not_dust' })
  const ok = confirmDelete !== undefined ? await confirmDelete({ dust: balance }) : await ctx.confirmations.ask({ type: 'confirmDelete', name, dust: balance })
  if (!ok) throw new CashkitError('usage', 'deleting was not confirmed', { reason: 'not_confirmed' })
  try {
    await client.deleteWallet()
  } catch (err) {
    if (err instanceof WalletError) throw fromWalletError(err)
    throw connectError(err)
  }
  await ctx.commit((t) => t.delete('connections', name))
}

/** Whether a stored connection is a Lightning wallet: a NIP-47 URI, or a Circle Wallet (a Hub connection string is not). */
export const isLightning = (c: Connection): boolean => (c.kind === 'nwc' || c.kind === 'circle_wallet') && (c.uri !== undefined || c.secret !== undefined)

/**
 * The NIP-47 client for a Lightning connection: from its URI, or a Circle Wallet's fields and the
 * member's secret. A Circle Wallet is refused while frozen (`auth`, `FROZEN`) and while a rotation
 * holds its old key (`usage`, `rotation_pending`): every NIP-47 request it would send is an
 * old-key request, which cancels the rotation.
 */
export async function nwcFor(ctx: Ctx, c: Connection): Promise<NwcClient> {
  if (c.uri !== undefined) return new NwcClient(ctx.clientDeps, await ctx.open(c.uri))
  if (c.kind === 'circle_wallet' && c.secret !== undefined && c.walletPubkey !== undefined && c.relays !== undefined) {
    if (c.frozen === true) throw new CashkitError('auth', 'this circle wallet is frozen: no payment is attempted until it is unfrozen or rotated', { nwcCode: 'FROZEN', input: c.id })
    refuseWhileRotating(ctx, c)
    return new NwcClient(ctx.clientDeps, { walletPubkey: c.walletPubkey, relays: c.relays, secret: await ctx.open(c.secret), extra: {} })
  }
  throw new CashkitError('usage', `"${c.id}" is a Cash Hub connection, not a Lightning wallet`, { input: c.id })
}
