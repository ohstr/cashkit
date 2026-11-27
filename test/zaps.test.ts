// Cash Zaps (NIP-CZ): identity tags, rule 2, counting, and wallet.zaps end
// to end over a fake Hub that signs zap bills. Cases follow nmilat
// nipCZ/*_test.go.
import { describe, expect, test } from 'vitest'
import {
  checkCashZapTags,
  countCashZaps,
  finalizeEvent,
  getPublicKey,
  isTrustedMinter,
  localSigner,
  parseCashZapInfo,
  parseIdentityTag,
  verifyCashZap,
} from '../src/core/index.js'
import { CashkitError } from '../src/wallet/index.js'
import { syncPocket } from '../src/adapters/sync-pocket.js'
import { fill } from './helpers.js'
import { harness, type Harness } from './walletHarness.js'

const failure = (p: Promise<unknown>): Promise<CashkitError> =>
  p.then(
    () => {
      throw new Error('expected a failure')
    },
    (e: unknown) => e as CashkitError,
  )

const SOCIAL = 'wss://social.test'
const X = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
const H = 'ab'.repeat(32)

describe('identity tags and rule 2', () => {
  test('[2] missing, empty or nostr is a pubkey; anything else a ConnectionKey', () => {
    expect(parseIdentityTag(['p', H])).toEqual({ value: H, kind: 'pubkey' })
    expect(parseIdentityTag(['p', H, 'nostr'])).toEqual({ value: H, kind: 'pubkey' })
    expect(parseIdentityTag(['p', H, 'discord'])).toEqual({ value: H, kind: 'connection_key', platform: 'discord' })
  })
  test('the spec’s Minter matches its x-only key, whatever the prefix', () => {
    expect(isTrustedMinter(`02${X}`, 'bitcoin', [{ minter: `03${X}`, chain: 'bitcoin' }])).toBe(true)
    expect(isTrustedMinter(`02${X}`, 'bitcoin', [{ minter: `02${X}`, chain: 'other' }])).toBe(false)
  })
  const base = [['p', H], ['amount', '21000'], ['chain', 'bitcoin'], ['cash', 'x'], ['w', H]]
  test.each([
    ['two p tags', [...base, ['p', H]]],
    ['an uppercase p', base.map((t) => (t[0] === 'p' ? ['p', H.toUpperCase()] : t))],
    ['a leading zero', base.map((t) => (t[0] === 'amount' ? ['amount', '021000'] : t))],
    ['ia on a pubkey p', [...base, ['ia', H]]],
    ['a ConnectionKey p without ia', base.map((t) => (t[0] === 'p' ? ['p', H, 'discord'] : t))],
    ['a P that is a pubkey', [...base, ['P', H]]],
  ])('refuses %s', (_, tags) => {
    expect(() => checkCashZapTags({ tags })).toThrow(expect.objectContaining({ code: 'zap_invalid' }))
  })
  test('a NIP-40 expiration tag is reported, not refused', () => {
    expect(checkCashZapTags({ tags: [...base, ['expiration', '1']] }).hasExpiration).toBe(true)
    expect(checkCashZapTags({ tags: base }).hasExpiration).toBeUndefined()
  })
  test('a 10522: a mint without a chain, or for a chain not accepted, is ignored', () => {
    const info = parseCashZapInfo({ kind: 10522, tags: [['chain', 'bitcoin'], ['mint', `02${X}`, 'bitcoin'], ['mint', `02${X}`, 'other'], ['mint', `02${X}`], ['relay', SOCIAL]] })
    expect(info).toEqual({ chains: ['bitcoin'], mints: [{ minter: `02${X}`, chain: 'bitcoin' }], relays: [SOCIAL] })
  })
})

async function pair(): Promise<{ alice: Harness; bob: Harness }> {
  const alice = await harness()
  const bob = await harness({ pool: alice.pool, bank: alice.bank })
  return { alice, bob }
}
const published = (h: Harness) => h.pool.published.filter((p) => p.event.kind === 9522).map((p) => p.event)

describe('wallet.zaps', () => {
  test('a zap on an event: a zap-signed bill, its 9522 published, rules 1–7 hold; 8 once the minter is trusted', async () => {
    const { alice, bob } = await pair()
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    const note = 'cd'.repeat(32)
    const r = await alice.wallet.zaps.send({ to: bob.me, amountMillis: 21_000n, target: { e: note, k: '1' }, content: 'Great post!', relays: [SOCIAL] })
    expect(r).toMatchObject({ published: true, countable: true, relays: [SOCIAL] })
    const [ev] = published(alice)
    expect(ev!.id).toBe(r.eventId)
    expect(ev!.tags.find((t) => t[0] === 'e')).toEqual(['e', note])
    expect(ev!.tags.some((t) => t[0] === 'a' || t[0] === 'expiration')).toBe(false)
    const v = verifyCashZap(ev!, { target: { pubkey: bob.me, created_at: 1 } })
    expect(v.rules).toMatchObject({ 1: true, 2: true, 3: true, 4: true, 5: true, 6: true, 7: true, 8: false })
    expect(v.countable).toBe(false)
    const trusted = verifyCashZap(ev!, { target: { pubkey: bob.me, created_at: 1 }, trusted: [{ minter: v.minter!, chain: v.tags!.chain }] })
    expect(trusted.countable).toBe(true)
    expect(countCashZaps([{ event: ev!, verdict: trusted }, { event: ev!, verdict: trusted }], { minLife: 0 }).totalMillis).toBe(21_000n)
    expect(countCashZaps([{ event: ev!, verdict: trusted }], { minLife: 0, deletions: new Set([ev!.id]) }).totalMillis).toBe(0n)
  })
  test('rule 9: a slice the Hub shows withdrawn is not claimed', async () => {
    const { alice, bob } = await pair()
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    await alice.wallet.zaps.send({ to: bob.me, amountMillis: 21_000n, target: { e: 'cd'.repeat(32) }, relays: [SOCIAL] })
    const [z] = await bob.wallet.zaps.list({ relays: [SOCIAL] })
    await bob.wallet.zaps.approveMinter(z!.minter!, z!.chain!)
    expect(await bob.wallet.zaps.trustedMinters()).toEqual([{ minter: z!.minter, chain: z!.chain }])
    const [ev] = published(alice)
    alice.bank.wallet(ev!.tags.find((t) => t[0] === 'cash')![1]!)!.withdrawRequestId = 'ab'.repeat(32)
    expect(await failure(bob.wallet.zaps.claim(ev!))).toMatchObject({ code: 'invalid_input', reason: 'rule_9', message: expect.stringMatching(/withdrawn/) })
  })
  test('rule 9: a cash_status timeout is a retryable read error, never spent (CASHKIT-0012, NIP-CZ §Receiving)', async () => {
    const alice = await harness()
    const bob = await harness({ pool: alice.pool, bank: alice.bank, deps: { replyWaitMs: 300 } })
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    await alice.wallet.zaps.send({ to: bob.me, amountMillis: 21_000n, target: { e: 'cd'.repeat(32) }, relays: [SOCIAL] })
    const [ev] = published(alice)
    const [z] = await bob.wallet.zaps.list({ relays: [SOCIAL] })
    await bob.wallet.zaps.approveMinter(z!.minter!, z!.chain!)
    // The minting Hub never answers the rule-9 cash_status: a timeout says nothing about the bill.
    alice.bank.loseReplyFor.add('cash_status')
    const err = await failure(bob.wallet.zaps.claim(ev!))
    expect(err.code).toBe('network')
    expect(err.retryable).toBe(true)
    // With the reply restored, the same zap claims: the bill was the recipient's all along.
    alice.bank.loseReplyFor.clear()
    expect(await bob.wallet.zaps.claim(ev!)).toMatchObject({ amount: 21_000n, mode: 'pubkey' })
  })
  test('the recipient sees it issued; claims it only once the minter is approved, after rule 9; then spends it', async () => {
    const { alice, bob } = await pair()
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    await alice.wallet.zaps.send({ to: bob.me, amountMillis: 21_000n, target: { e: 'cd'.repeat(32) }, relays: [SOCIAL] })
    const [z] = await bob.wallet.zaps.list({ relays: [SOCIAL] })
    expect(z).toMatchObject({ status: 'issued', valid: true, trusted: false, amountMillis: 21_000n })
    const [ev] = published(alice)
    expect(await failure(bob.wallet.zaps.claim(ev!))).toMatchObject({ reason: 'minter_untrusted' })
    expect(await bob.wallet.zaps.approveMinter(z!.minter!, z!.chain!)).toEqual({ networkUnverifiable: true })
    const h = await bob.wallet.zaps.claim(ev!)
    expect(h).toMatchObject({ amount: 21_000n, mode: 'pubkey' })
    const row = (await bob.storage.tx('r', (t) => t.get('holdings', h.id)))!
    expect(row).toMatchObject({ origin: 'zap' })
    expect(row.zap?.recipient).toBe(bob.me)
    expect((await bob.wallet.zaps.list({ relays: [SOCIAL] }))[0]!.status).toBe('claimed')
    // The zap bill is spendable: its provenance comes from its stored zap fields.
    const sent = await bob.wallet.send({ amount: 1_000n, to: alice.me })
    expect(sent.sent).toBe(1_000n)
  })
  test('a zap claimed twice: the second claim is a conflict and one bill is held (§Counting)', async () => {
    const { alice, bob } = await pair()
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    await alice.wallet.zaps.send({ to: bob.me, amountMillis: 21_000n, target: { e: 'cd'.repeat(32) }, relays: [SOCIAL] })
    const [ev] = published(alice)
    const [z] = await bob.wallet.zaps.list({ relays: [SOCIAL] })
    await bob.wallet.zaps.approveMinter(z!.minter!, z!.chain!)
    await bob.wallet.zaps.claim(ev!)
    expect(await failure(bob.wallet.zaps.claim(ev!))).toMatchObject({ code: 'conflict' })
    const held = (await bob.storage.tx('r', (t) => t.list('holdings'))).filter((h) => h.status === 'held')
    expect(held.map((h) => h.amount)).toEqual([21_000n])
    expect(bob.wallet.state.balance.loki?.held).toBe(21_000n)
  })
  test('a profile zap is valid but never counted', async () => {
    const { alice, bob } = await pair()
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    const r = await alice.wallet.zaps.send({ to: bob.me, amountMillis: 1_000n, relays: [SOCIAL] })
    expect(r).toMatchObject({ countable: false, reason: 'no_target' })
  })
  test('a lost reply: the 9522 is published only once the lookup finds the bill', async () => {
    const { alice, bob } = await pair()
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    alice.bank.loseReplyFor.add('cash_transfer')
    expect((await failure(alice.wallet.zaps.send({ to: bob.me, amountMillis: 2_000n, target: { e: 'cd'.repeat(32) }, relays: [SOCIAL] }))).code).toBe('indeterminate')
    expect(published(alice)).toHaveLength(0)
    alice.bank.loseReplyFor.clear()
    await alice.wallet.settle()
    expect(published(alice)).toHaveLength(1)
    await alice.wallet.settle()
    expect(published(alice)).toHaveLength(1)
  })
  test('refuses a bill on another chain even when its value covers the zap', async () => {
    const { alice, bob } = await pair()
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    const args = { to: bob.me, amountMillis: 2_000n, relays: [SOCIAL] }
    expect(await failure(alice.wallet.zaps.send({ ...args, chain: 'bitcoin' }))).toMatchObject({ reason: 'no_zap_bill' })
    expect(published(alice)).toHaveLength(0)
    expect(await alice.wallet.zaps.send({ ...args, chain: 'flokicoin' })).toMatchObject({ published: true })
  })
  test('plan names the bill send then uses, without moving anything', async () => {
    const { alice, bob } = await pair()
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    const args = { to: bob.me, amountMillis: 2_000n, relays: [SOCIAL] }
    const plan = await alice.wallet.zaps.plan(args)
    expect(plan).toMatchObject({ amountMillis: 50_000n, listed: false })
    expect(published(alice)).toHaveLength(0)
    expect((await alice.storage.tx('r', (t) => t.get('holdings', plan.holdingId)))?.status).toBe('held')
    await alice.wallet.zaps.send(args)
    expect((await alice.storage.tx('r', (t) => t.get('holdings', plan.holdingId)))?.status).not.toBe('held')
  })
  test('no pubkey bill covers the amount', async () => {
    const { alice, bob } = await pair()
    expect(await failure(alice.wallet.zaps.send({ to: bob.me, amountMillis: 1n, relays: [SOCIAL] }))).toMatchObject({ reason: 'no_zap_bill' })
  })
})

describe('wallet.zaps: the 9522 is published until a relay takes it', () => {
  test('every relay down at send: settle() publishes it once one is back, then no more', async () => {
    const { alice, bob } = await pair()
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    alice.pool.relay(SOCIAL).down = true
    const r = await alice.wallet.zaps.send({ attemptId: 'outage', to: bob.me, amountMillis: 2_000n, target: { e: 'cd'.repeat(32) }, relays: [SOCIAL] })
    expect(await alice.wallet.zaps.status('outage')).toBe('pending')
    expect(r.published).toBe(false)
    expect(published(alice)).toHaveLength(0)
    await alice.wallet.settle()
    expect(published(alice)).toHaveLength(0)
    alice.pool.relay(SOCIAL).down = false
    await alice.wallet.settle()
    expect(published(alice).map((e) => e.id)).toEqual([r.eventId])
    expect(await alice.wallet.zaps.status('outage')).toBe('published')
    expect(await alice.wallet.zaps.status('other')).toBe('unknown')
    await alice.wallet.settle()
    expect(published(alice)).toHaveLength(1)
  })
})

describe('wallet.zaps.claim: a restoring device recovers a zap bill from its pocket (CASHKIT-0010)', () => {
  const POCKET = ['wss://zap-pocket.test']
  const withPocket = (alice: Harness) => ({ pool: alice.pool, bank: alice.bank, identity: false as const, deps: { pocket: syncPocket({ pool: alice.pool, relays: POCKET, minRelays: 1, readTimeoutMs: 300 }) } })
  test('the claimed bill keeps its 9522 as `source`; a second device re-fetches it, recovers the provenance and spends the bill', async () => {
    const bobKey = fill(0x5e, 32)
    const bobPub = getPublicKey(bobKey)
    const alice = await harness()
    const device1 = await harness(withPocket(alice))
    await device1.wallet.identity.useSigner(localSigner(bobKey))
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    await alice.wallet.zaps.send({ to: bobPub, amountMillis: 21_000n, target: { e: 'cd'.repeat(32) }, relays: [SOCIAL] })
    const [ev] = published(alice)
    const [z] = await device1.wallet.zaps.list({ relays: [SOCIAL] })
    await device1.wallet.zaps.approveMinter(z!.minter!, z!.chain!)
    const claimed = await device1.wallet.zaps.claim(ev!)
    const row1 = (await device1.storage.tx('r', (t) => t.get('holdings', claimed.id)))!
    // The claimed holding keeps the 9522's id, so its pocket entry can carry `source` (NIP-CP §Kind 9525).
    expect(row1.zapSource).toBe(ev!.id)
    // The 9522 stays on the social relay, separate from the Hub and Pocket.
    await device1.wallet.pocket.sync()
    // A second device of the same user, holding nothing but the pocket, imports and recovers the provenance.
    const devices = withPocket(alice)
    const device2 = await harness({ ...devices, deps: { ...devices.deps, zapDiscoveryRelays: () => [SOCIAL] } })
    await device2.wallet.identity.useSigner(localSigner(bobKey))
    const rep = await device2.wallet.pocket.sync()
    expect(rep.imported).toHaveLength(1)
    const imported = (await device2.storage.tx('r', (t) => t.get('holdings', rep.imported[0]!)))!
    expect(imported).toMatchObject({ minterPubkey: z!.minter, origin: 'received' })
    expect(imported.zap?.recipient).toBe(bobPub)
    expect(imported.zapSource).toBe(ev!.id)
    // The recovered minter and Cash Zap fields make the zap bill spendable on the restoring device.
    expect((await device2.wallet.send({ amount: 1_000n, to: alice.me })).sent).toBe(1_000n)
  })
  test('without the 9522 reachable, the bill is imported but carries no recovered provenance', async () => {
    const bobKey = fill(0x5f, 32)
    const bobPub = getPublicKey(bobKey)
    const alice = await harness()
    const device1 = await harness(withPocket(alice))
    await device1.wallet.identity.useSigner(localSigner(bobKey))
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    await alice.wallet.zaps.send({ to: bobPub, amountMillis: 21_000n, target: { e: 'cd'.repeat(32) }, relays: [SOCIAL] })
    const [ev] = published(alice)
    const [z] = await device1.wallet.zaps.list({ relays: [SOCIAL] })
    await device1.wallet.zaps.approveMinter(z!.minter!, z!.chain!)
    await device1.wallet.zaps.claim(ev!)
    await device1.wallet.pocket.sync() // the 9522 is NOT republished to the bill's relays
    const device2 = await harness(withPocket(alice))
    await device2.wallet.identity.useSigner(localSigner(bobKey))
    const rep = await device2.wallet.pocket.sync()
    expect(rep.imported).toHaveLength(1)
    const imported = (await device2.storage.tx('r', (t) => t.get('holdings', rep.imported[0]!)))!
    // `source` is kept so the app can still re-fetch and claim the incoming zap; no minter/zap is invented.
    expect(imported).toMatchObject({ zapSource: ev!.id })
    expect(imported.minterPubkey).toBeUndefined()
    expect(imported.zap).toBeUndefined()
    const renewed = withPocket(alice)
    const reopened = await device2.reopen({ ...renewed.deps, zapDiscoveryRelays: () => [SOCIAL] })
    await reopened.identity.useSigner(localSigner(bobKey))
    await reopened.pocket.sync()
    expect((await device2.storage.tx('r', t => t.get('holdings', imported.id)))?.zap?.recipient).toBe(bobPub)
  })
})

describe('wallet.zaps.claim: rule 8 from the user’s own 10522', () => {
  test('a minter listed in the user’s 10522 is trusted for the claim, as the list shows it', async () => {
    const alice = await harness()
    const key = fill(0x5b, 32)
    const bob = await harness({ pool: alice.pool, bank: alice.bank, identity: false })
    await bob.wallet.identity.useSigner(localSigner(key))
    const me = getPublicKey(key)
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    await alice.wallet.zaps.send({ to: me, amountMillis: 21_000n, target: { e: 'cd'.repeat(32) }, relays: [SOCIAL] })
    const [ev] = published(alice)
    const [z0] = await bob.wallet.zaps.list({ relays: [SOCIAL] })
    await alice.pool.publish(SOCIAL, finalizeEvent({ kind: 10522, created_at: Math.floor(Date.now() / 1000), tags: [['chain', z0!.chain!], ['mint', z0!.minter!, z0!.chain!], ['relay', SOCIAL]], content: '' }, key))
    expect(await failure(bob.wallet.zaps.claim(ev!))).toMatchObject({ reason: 'minter_untrusted' })
    const [z] = await bob.wallet.zaps.list({ relays: [SOCIAL] })
    expect(z).toMatchObject({ trusted: true })
    expect(await bob.wallet.zaps.claim(ev!)).toMatchObject({ amount: 21_000n })
  })
  test('relays given to claim are read for the 10522', async () => {
    const alice = await harness()
    const key = fill(0x5c, 32)
    const bob = await harness({ pool: alice.pool, bank: alice.bank, identity: false })
    await bob.wallet.identity.useSigner(localSigner(key))
    await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
    await alice.wallet.zaps.send({ to: getPublicKey(key), amountMillis: 21_000n, target: { e: 'cd'.repeat(32) }, relays: [SOCIAL] })
    const [ev] = published(alice)
    const v = verifyCashZap(ev!, {})
    await alice.pool.publish(SOCIAL, finalizeEvent({ kind: 10522, created_at: Math.floor(Date.now() / 1000), tags: [['chain', v.tags!.chain], ['mint', v.minter!, v.tags!.chain]], content: '' }, key))
    expect(await bob.wallet.zaps.claim(ev!, { relays: [SOCIAL] })).toMatchObject({ amount: 21_000n })
  })
})

test('NIP-CZ uses 10522 before NIP-65 read relays and never sends to recipient write-only relays', async () => {
  const alice = await harness()
  const key = fill(0x52, 32)
  const to = getPublicKey(key)
  const read = 'wss://read.test'
  const write = 'wss://write.test'
  const both = 'wss://both.test'
  const inbox = 'wss://zap.test'
  await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
  await alice.pool.publish(SOCIAL, finalizeEvent({ kind: 10002, created_at: 1, tags: [['r', read, 'read'], ['r', write, 'write'], ['r', both]], content: '' }, key))
  const args = { to, amountMillis: 2_000n, relays: [SOCIAL] }
  // oxlint-disable-next-line unicorn/no-array-sort -- sorts fresh copies
  expect([...(await alice.wallet.zaps.send(args)).relays].sort()).toEqual([SOCIAL, read, both].sort())
  await alice.pool.publish(write, finalizeEvent({ kind: 10522, created_at: 2, tags: [['relay', inbox]], content: '' }, key))
  // oxlint-disable-next-line unicorn/no-array-sort -- sorts fresh copies
  expect([...(await alice.wallet.zaps.send(args)).relays].sort()).toEqual([SOCIAL, inbox].sort())
  expect(alice.pool.published.filter(p => p.event.kind === 9522 && p.relay === write)).toHaveLength(0)
})

/** A forger's copy of a real 9522: the same token, re-signed by another key, optionally re-tagged to another note. */
const forge = (ev: { readonly tags: readonly (readonly string[])[]; readonly content: string; readonly created_at: number }, key: Uint8Array, e?: string) =>
  finalizeEvent({ kind: 9522, created_at: ev.created_at + 1, tags: ev.tags.map((t) => (t[0] === 'e' && e !== undefined ? ['e', e] : [...t])), content: ev.content }, key)
async function zapped() {
  const { alice, bob } = await pair()
  await alice.wallet.receive(alice.bank.mintToPubkey(50_000n, alice.me).token)
  await alice.wallet.zaps.send({ to: bob.me, amountMillis: 21_000n, target: { e: 'cd'.repeat(32) }, relays: [SOCIAL] })
  const [ev] = published(alice)
  return { alice, bob, ev: ev! }
}

describe('wallet.zaps.list: copies of one token (CASHKIT-0018, NIP-CZ §Counting)', () => {
  test('a lone genuine zap is unchanged: one entry, approvable', async () => {
    const { bob } = await zapped()
    const list = await bob.wallet.zaps.list({ relays: [SOCIAL] })
    expect(list).toHaveLength(1)
    expect(list[0]).toMatchObject({ valid: true, trusted: false, approvable: true })
    expect(list[0]!.copyOf).toBeUndefined()
    expect(list[0]!.contested).toBeUndefined()
  })
  test('a trusted original and its forged copies: one entry, the copies marked and never approvable or claimable', async () => {
    const { alice, bob, ev } = await zapped()
    const v = verifyCashZap(ev, {})
    await bob.wallet.zaps.approveMinter(v.minter!, v.tags!.chain)
    const resigned = forge(ev, fill(0x71, 32))
    const retagged = forge(ev, fill(0x72, 32), 'ef'.repeat(32))
    await alice.pool.publish(SOCIAL, resigned)
    await alice.pool.publish(SOCIAL, retagged)
    const list = await bob.wallet.zaps.list({ relays: [SOCIAL] })
    expect(list).toHaveLength(3)
    const byId = new Map(list.map((z) => [z.id, z]))
    expect(byId.get(ev.id)).toMatchObject({ trusted: true, approvable: false, status: 'issued' })
    expect(byId.get(ev.id)!.copyOf).toBeUndefined()
    for (const c of [resigned, retagged]) {
      const z = byId.get(c.id)!
      // Each copy recovers its own, random Minter: a forger's key an app must not offer to approve.
      expect(z.valid).toBe(true)
      expect(z.minter).not.toBe(v.minter)
      expect(z).toMatchObject({ copyOf: ev.id, trusted: false, approvable: false, countable: false })
    }
    expect(list.filter((z) => z.copyOf === undefined)).toHaveLength(1)
    expect(await failure(bob.wallet.zaps.claim(resigned))).toMatchObject({ code: 'invalid_input', reason: 'copy_contested' })
    expect(await bob.wallet.zaps.trustedMinters()).toEqual([{ minter: v.minter, chain: v.tags!.chain }])
    expect(await bob.wallet.zaps.claim(ev)).toMatchObject({ amount: 21_000n })
  })
  test('copies recovering different Minters, none trusted: contested, not approvable, claim refused', async () => {
    const { alice, bob, ev } = await zapped()
    const copy = forge(ev, fill(0x73, 32), 'ef'.repeat(32))
    await alice.pool.publish(SOCIAL, copy)
    const list = await bob.wallet.zaps.list({ relays: [SOCIAL] })
    expect(list).toHaveLength(2)
    for (const z of list) expect(z).toMatchObject({ contested: true, approvable: false, countable: false, trusted: false })
    expect(list.every((z) => z.copyOf === undefined)).toBe(true)
    // Neither is claimed: neither Minter is known to be the issuer, so neither is offered for approval.
    for (const e of [ev, copy]) expect(await failure(bob.wallet.zaps.claim(e))).toMatchObject({ code: 'invalid_input', reason: 'copy_contested' })
    // A wallet that has not listed reads the copies itself from the relays given to claim.
    const fresh = await bob.reopen()
    expect(await failure(fresh.zaps.claim(copy, { relays: [SOCIAL] }))).toMatchObject({ reason: 'copy_contested' })
    expect(await bob.wallet.zaps.trustedMinters()).toEqual([])
  })
})
