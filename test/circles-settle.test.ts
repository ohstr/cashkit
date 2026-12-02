// CASHKIT-0023: a rotation whose outcome notification was missed (NIP-47 notifications are
// ephemeral, so no relay keeps one for a device that was not listening) is settled by the
// join lookup on the new key, which cancels nothing; cancelRotation; what CircleView says.
import { describe, expect, test } from 'vitest'
import type { CashkitError } from '../src/wallet/index.js'
import { FakeCircle } from './fakeCircle.js'
import { harness } from './walletHarness.js'

const terms = { maxAmount: 50_000n, maxReceive: 80_000n, budgetRenewal: 'monthly' as const }
const DELAY = 432000

const failure = (p: Promise<unknown>): Promise<CashkitError> =>
  p.then(
    () => {
      throw new Error('expected a failure')
    },
    (e: unknown) => e as CashkitError,
  )

async function eventually(check: () => boolean | Promise<boolean>, what: string, ms = 10_000): Promise<void> {
  const end = Date.now() + ms
  while (!(await check())) {
    if (Date.now() > end) throw new Error(`timed out: ${what}`)
    await new Promise((r) => setTimeout(r, 25))
  }
}

async function setup() {
  let now = Date.now()
  const h = await harness({ deps: { nwcTimeoutMs: 2000, clock: () => now } })
  const circle = new FakeCircle(h.bank, { rotationDelaySecs: DELAY })
  const r = await h.wallet.circles.join(circle.string, terms)
  const w = circle.wallets.get(r.walletPubkey)!
  const advance = (secs: number) => (now += secs * 1000)
  return { h, circle, r, w, advance }
}

describe('circles.settleRotation: a missed outcome is asked of the Hub', () => {
  test('completed while this device was not listening: the new key is installed, and nothing was sent over the old one', async () => {
    const { h, circle, r, w } = await setup()
    w.balance = 1234n
    const ev = await h.wallet.circles.memberRequest(r.name, 'rotate')
    const newKey = ev.tags.find((t) => t[0] === 'connection')![1]!
    expect(circle.submit(ev)).toBeUndefined()
    expect(await h.wallet.circles.settleRotation(r.name)).toMatchObject({ state: 'pending' })
    expect((await h.wallet.circles.list())[0]!.rotation).toMatchObject({ newConnectionPubkey: newKey })
    circle.completeRotation(w) // its rotation_completed goes to nobody
    expect(await h.wallet.circles.settleRotation(r.name)).toEqual({ state: 'completed' })
    const [c] = await h.wallet.circles.list()
    expect(c).toMatchObject({ connectionPubkey: newKey, frozen: false })
    expect(c!.rotation).toBeUndefined()
    expect(w.seen).toEqual([]) // no old-key request at any point
    expect((await (await h.wallet.lightning(r.name)).getBalance()).balance).toBe(1234)
  }, 30_000)

  test('cancelled at the Hub, or never received: the old key is still the wallet\'s, so the local rotation is dropped', async () => {
    const { h, circle, r, w } = await setup()
    const ev = await h.wallet.circles.memberRequest(r.name, 'rotate')
    expect(circle.submit(ev)).toBeUndefined()
    circle.cancelRotation(w) // its rotation_cancelled goes to nobody
    expect(await h.wallet.circles.settleRotation(r.name)).toEqual({ state: 'cancelled' })
    expect((await h.wallet.circles.list())[0]!.rotation).toBeUndefined()
    // Never submitted at all: the same.
    await h.wallet.circles.memberRequest(r.name, 'rotate')
    expect(await h.wallet.circles.settleRotation(r.name)).toEqual({ state: 'cancelled' })
    expect((await (await h.wallet.lightning(r.name)).getBalance()).balance).toBe(0)
  }, 30_000)

  test('no rotation: none', async () => {
    const { h, r } = await setup()
    expect(await h.wallet.circles.settleRotation(r.name)).toEqual({ state: 'none' })
  }, 30_000)
})

describe('circles.watch settles a due rotation itself', () => {
  test('heard rotation_pending, then the app closed and missed rotation_completed: reopened, the watch installs the new key once due', async () => {
    const h = await harness({ deps: { nwcTimeoutMs: 2000 } })
    const circle = new FakeCircle(h.bank, { rotationDelaySecs: 2 })
    const r = await h.wallet.circles.join(circle.string, terms)
    const w = circle.wallets.get(r.walletPubkey)!
    const alerts: string[] = []
    let stop = await h.wallet.circles.watch(r.name, { onAlert: (a) => alerts.push(a) })
    const ev = await h.wallet.circles.memberRequest(r.name, 'rotate')
    const newKey = ev.tags.find((t) => t[0] === 'connection')![1]!
    expect(circle.submit(ev)).toBeUndefined()
    await eventually(() => alerts.includes('rotation_alert'), 'rotation_pending heard')
    stop() // the app closes
    circle.completeRotation(w) // rotation_completed goes to nobody
    stop = await h.wallet.circles.watch(r.name, { onAlert: (a) => alerts.push(a) })
    try {
      await eventually(() => alerts.includes('rotation_completed'), 'settled by the watch')
      expect((await h.wallet.circles.list())[0]).toMatchObject({ connectionPubkey: newKey })
      expect(w.seen).toEqual([])
    } finally {
      stop()
    }
  }, 30_000)
})

describe('circles.cancelRotation', () => {
  test('pending at the Hub: one old-key request cancels it there, and it is dropped here', async () => {
    const { h, circle, r, w } = await setup()
    expect(circle.submit(await h.wallet.circles.memberRequest(r.name, 'rotate'))).toBeUndefined()
    const v = await h.wallet.circles.cancelRotation(r.name)
    expect(v.rotation).toBeUndefined()
    expect(circle.pendingRotations.size).toBe(0)
    expect(w.seen.length).toBe(1)
    expect((await (await h.wallet.lightning(r.name)).getBalance()).balance).toBe(0)
  }, 30_000)

  test('never received by the Hub: dropped here with nothing sent over the old key', async () => {
    const { h, r, w } = await setup()
    await h.wallet.circles.memberRequest(r.name, 'rotate')
    expect((await h.wallet.circles.cancelRotation(r.name)).rotation).toBeUndefined()
    expect(w.seen).toEqual([])
  }, 30_000)

  test('already completed: refused; none pending: refused', async () => {
    const { h, circle, r, w } = await setup()
    expect(await failure(h.wallet.circles.cancelRotation(r.name))).toMatchObject({ code: 'usage', reason: 'no_rotation' })
    expect(circle.submit(await h.wallet.circles.memberRequest(r.name, 'rotate'))).toBeUndefined()
    circle.completeRotation(w)
    expect(await failure(h.wallet.circles.cancelRotation(r.name))).toMatchObject({ code: 'conflict', reason: 'rotation_completed' })
  }, 30_000)
})

describe('CircleView', () => {
  test('carries the rotation delay and when this device asked for its rotation', async () => {
    const { h, r } = await setup()
    expect((await h.wallet.circles.list())[0]).toMatchObject({ rotatable: true, rotationDelaySecs: DELAY })
    await h.wallet.circles.memberRequest(r.name, 'rotate')
    const rot = (await h.wallet.circles.list())[0]!.rotation!
    expect(typeof rot.since).toBe('number')
    expect(rot.elsewhere).toBeUndefined()
  }, 30_000)
})
