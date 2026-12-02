// Backups (design §10): export, restore elsewhere, and spend.
import { describe, expect, test } from 'vitest'
import { localSigner, newCashTarget } from '../src/core/index.js'
import { MemoryStorage } from '../src/adapters/storage-memory.js'
import { NoneVault } from '../src/adapters/vault-none.js'
import { PassphraseVault } from '../src/adapters/vault-passphrase.js'
import { BACKUP_FORMAT, decodeRow, type BackupFile } from '../src/wallet/index.js'
import { FakeBank } from './fakeBank.js'
import { fill } from './helpers.js'
import { FakeNwcWallet, harness, type Harness } from './walletHarness.js'

const LOGN = { logN: 4 }

async function loaded(): Promise<{ h: Harness; nwc: FakeNwcWallet; cashSecret: string; note: string }> {
  const vault = await PassphraseVault.create('device pw', LOGN)
  const h = await harness({ deps: { vault } })
  const nwc = new FakeNwcWallet(h.pool)
  await h.wallet.connections.add('main', nwc.uri)
  const t = newCashTarget()
  await h.wallet.receive(`${h.bank.mintToCash(3000n, t.secret).token}#${t.secret}`)
  await h.wallet.receive(h.bank.mintToPubkey(5000n, h.me).token)
  const sent = await h.wallet.send({ holdings: [(await h.wallet.holdings())[1]!.id], amount: 1000n })
  const cash = (await h.wallet.holdings()).find((x) => x.mode === 'cash')!
  return { h, nwc, cashSecret: (await h.wallet.exportHolding(cash.id)).split('#')[1]!, note: sent.cashNote! }
}

describe('backup', () => {
  // design §10: logN, r AND p are read from the file's kdf. Pins CASHKIT-0009 —
  // deriveKey must not hardcode r=8/p=1, or a non-default-param backup opens here
  // but fails cross-client (cashctl reads r/p).
  test('round-trips a backup with non-default scrypt r/p (reads them from the file)', async () => {
    const { h } = await loaded()
    const text = await h.wallet.exportBackup('backup pw', { logN: 4, r: 2, p: 2 })
    const f = JSON.parse(text) as BackupFile
    expect([f.kdf.r, f.kdf.p]).toEqual([2, 2])

    const fresh = await harness({ identity: false, pool: h.pool, bank: h.bank, deps: { vault: new NoneVault(), storage: new MemoryStorage() } })
    const sum = await fresh.wallet.importBackup(text, 'backup pw')
    expect(sum.holdings).toBe(3)

    // Tampering kdf.r must break the derived key — proof the file's r is used.
    const tampered = JSON.stringify({ ...f, kdf: { ...f.kdf, r: 8 } })
    const fresh2 = await harness({ identity: false, pool: h.pool, bank: h.bank, deps: { vault: new NoneVault(), storage: new MemoryStorage() } })
    await expect(fresh2.wallet.importBackup(tampered, 'backup pw')).rejects.toThrow()
  })

  test('refuses scrypt settings whose product is too costly, before deriving anything', async () => {
    const { h } = await loaded()
    const f = JSON.parse(await h.wallet.exportBackup('backup pw', { logN: 4, r: 2, p: 2 })) as BackupFile
    const costly = JSON.stringify({ ...f, kdf: { ...f.kdf, logN: 22, r: 32, p: 16 } })
    const fresh = await harness({ identity: false, pool: h.pool, bank: h.bank, deps: { vault: new NoneVault(), storage: new MemoryStorage() } })
    const started = Date.now()
    await expect(fresh.wallet.importBackup(costly, 'backup pw')).rejects.toMatchObject({ reason: 'kdf_too_costly' })
    expect(Date.now() - started).toBeLessThan(1000)
  })

  test('restores into a fresh wallet with another vault, intact and spendable', async () => {
    const { h, cashSecret, note } = await loaded()
    const text = await h.wallet.exportBackup('backup pw', LOGN)
    const fresh = await harness({ identity: false, pool: h.pool, bank: h.bank, deps: { vault: new NoneVault(), storage: new MemoryStorage() } })
    const sum = await fresh.wallet.importBackup(text, 'backup pw')
    expect(sum).toMatchObject({ walletId: h.wallet.walletId, holdings: 3, handoffs: 1, connections: 1, identity: true })
    const w = fresh.wallet
    expect(w.walletId).toBe(h.wallet.walletId)
    expect((await w.identity.get())?.pubkey).toBe(h.me)
    expect((await w.holdings()).map((x) => [x.mode, x.amount])).toEqual((await h.wallet.holdings()).map((x) => [x.mode, x.amount]))
    const cash = (await w.holdings()).find((x) => x.mode === 'cash')!
    expect((await w.exportHolding(cash.id)).split('#')[1]).toBe(cashSecret)
    expect((await w.handoffs({ includeSecrets: true }))[0]!.handoff).toBe(note)
    expect((await w.connections.list())[0]).toMatchObject({ name: 'main', isDefault: true })
    // The restored wallet can move the money: its keys and secrets are real.
    expect((await w.send({ amount: 3500n })).sent).toBe(3500n)
  })
  test('round-trips bills of more than one currency (no schema or format change)', async () => {
    const vault = await PassphraseVault.create('device pw', LOGN)
    const h = await harness({ deps: { vault } })
    const sat = new FakeBank(h.pool, ['wss://satbank.test'], { seed: 0x33, hrp: 'satscash' })
    await sat.start()
    await h.wallet.receive(h.bank.mintToPubkey(5000n, h.me).token) // loki
    await h.wallet.receive(sat.mintToPubkey(7000n, h.me).token) // sat
    expect(new Set((await h.wallet.holdings()).map((x) => x.unit))).toEqual(new Set(['loki', 'sat']))
    const text = await h.wallet.exportBackup('backup pw', LOGN)
    // Still a v3 backup: the currency lives in each token's HRP, so nothing new is stored.
    expect(decodeRow<BackupFile>(text)).toMatchObject({ format: BACKUP_FORMAT, version: 3 })
    const fresh = await harness({ identity: false, pool: h.pool, bank: h.bank, deps: { vault: new NoneVault(), storage: new MemoryStorage() } })
    const sum = await fresh.wallet.importBackup(text, 'backup pw')
    expect(sum.holdings).toBe(2)
    // Both currencies survive the round trip, each reported on its own (never summed).
    expect(new Set((await fresh.wallet.holdings()).map((x) => x.unit))).toEqual(new Set(['loki', 'sat']))
    const bal = await fresh.wallet.balance({ refresh: false })
    expect(bal.holdings.loki?.held).toBe(5000n)
    expect(bal.holdings.sat?.held).toBe(7000n)
  })
  test('the file holds no secret in the clear, and amounts as exact integers', async () => {
    const { h, nwc, cashSecret, note } = await loaded()
    const text = await h.wallet.exportBackup('backup pw', LOGN)
    const priv = (await h.wallet.identity.export('x', LOGN)).length > 0
    expect(priv).toBe(true)
    for (const secret of [cashSecret, note.split('#')[1]!, Buffer.from(nwc.appSecret).toString('hex')]) expect(text).not.toContain(secret)
    const f = decodeRow<BackupFile>(text)
    expect(f).toMatchObject({ format: BACKUP_FORMAT, version: 3, kdf: { name: 'scrypt', logN: 4, r: 8, p: 1 } })
    expect((f.collections.holdings as { amount?: bigint }[]).map((x) => x.amount)).toContain(3000n)
    expect(text).toContain('{"$bigint":"3000"}')
    expect(JSON.stringify(f.collections.identity)).toContain('"priv":{"sealed":')
  })
  test('refuses a wrong passphrase, a damaged or foreign file, a newer format, and a wallet that is not empty', async () => {
    const { h } = await loaded()
    const text = await h.wallet.exportBackup('backup pw', LOGN)
    const fresh = async () => (await harness({ identity: false, pool: h.pool, bank: h.bank })).wallet
    await expect((await fresh()).importBackup(text, 'nope')).rejects.toMatchObject({ code: 'auth' })
    await expect((await fresh()).importBackup('not json', 'backup pw')).rejects.toMatchObject({ code: 'invalid_input' })
    await expect((await fresh()).importBackup('{"format":"other"}', 'backup pw')).rejects.toMatchObject({ code: 'invalid_input' })
    await expect((await fresh()).importBackup(text.replace('"version":3', '"version":9'), 'backup pw')).rejects.toMatchObject({ code: 'usage' })
    const f = decodeRow<BackupFile>(text)
    const row = (f.collections.holdings as { cashSecret?: { sealed: string } }[]).find((x) => x.cashSecret !== undefined)!
    row.cashSecret = { sealed: row.cashSecret!.sealed.slice(0, -4) + 'AAAA' }
    const { encodeRow } = await import('../src/wallet/index.js')
    await expect((await fresh()).importBackup(encodeRow(f), 'backup pw')).rejects.toThrow(/integrity check/)
    await expect(h.wallet.importBackup(text, 'backup pw')).rejects.toMatchObject({ code: 'exists' })
  })
  test('a tampered plaintext field (not a secret) is rejected on restore: the whole backup is authenticated', async () => {
    const { h } = await loaded()
    const text = await h.wallet.exportBackup('backup pw', LOGN)
    const f = decodeRow<BackupFile>(text)
    // Inflate a holding's plaintext amount, leaving every sealed secret untouched.
    const holding = (f.collections.holdings as { amount?: bigint }[]).find((x) => x.amount === 3000n)!
    holding.amount = 9_999_999n
    const { encodeRow } = await import('../src/wallet/index.js')
    const fresh = await harness({ identity: false, pool: h.pool, bank: h.bank })
    await expect(fresh.wallet.importBackup(encodeRow(f), 'backup pw')).rejects.toMatchObject({ code: 'invalid_input' })
    expect(await fresh.wallet.holdings()).toEqual([])
  })
  test('state.backupStale: a wallet opened with a signer and holding nothing is not stale (its identity row holds no key)', async () => {
    const h = await harness({ identity: false })
    await h.wallet.identity.useSigner(localSigner(fill(3, 32)))
    expect(h.wallet.state.backupStale).toBe(false)
  })
  test('state.backupStale: false when empty, true after value moves, false after an export', async () => {
    const h = await harness({ identity: false })
    expect(h.wallet.state.backupStale).toBe(false)
    await h.wallet.identity.generate()
    await h.wallet.reload()
    expect(h.wallet.state.backupStale).toBe(true)
    await h.wallet.exportBackup('pw', LOGN)
    await h.wallet.reload()
    expect(h.wallet.state).toMatchObject({ backupStale: false })
    expect(h.wallet.state.lastBackupAt).toBeGreaterThan(0)
    await h.wallet.receive(h.bank.mintToPubkey(5000n, (await h.wallet.identity.get())!.pubkey).token)
    await h.wallet.reload()
    expect(h.wallet.state.backupStale).toBe(true)
  })
  test('an empty passphrase is refused', async () => {
    const h = await harness()
    await expect(h.wallet.exportBackup('')).rejects.toMatchObject({ code: 'usage' })
  })

  // An app that opens its wallet with a signer (Bzz) always has a bare signer identity row:
  // that alone must not block a restore, while another identity's backup is refused.
  test('restores into a fresh wallet opened with the same signer; another signer is refused', async () => {
    const key = fill(0x61, 32)
    const a = await harness({ identity: false, deps: { signer: localSigner(key), vault: new NoneVault() } })
    const me = localSigner(key).pubkey
    await a.wallet.receive(a.bank.mintToPubkey(4000n, me).token)
    const text = await a.wallet.exportBackup('backup pw', LOGN)

    const b = await harness({ identity: false, pool: a.pool, bank: a.bank, deps: { signer: localSigner(key), vault: new NoneVault(), storage: new MemoryStorage() } })
    const sum = await b.wallet.importBackup(text, 'backup pw')
    expect(sum.holdings).toBe(1)
    expect((await b.wallet.holdings()).reduce((n, h) => n + (h.amount ?? 0n), 0n)).toBe(4000n)

    const c = await harness({ identity: false, pool: a.pool, bank: a.bank, deps: { signer: localSigner(fill(0x62, 32)), vault: new NoneVault(), storage: new MemoryStorage() } })
    await expect(c.wallet.importBackup(text, 'backup pw')).rejects.toMatchObject({ code: 'conflict' })
    expect(await c.wallet.holdings()).toHaveLength(0)
  })
})

describe('verifyBackup and an unstamped export', () => {
  test('verifyBackup checks a file as importBackup would and writes nothing', async () => {
    const { h } = await loaded()
    const text = await h.wallet.exportBackup('backup pw', LOGN)
    const fresh = await harness({ identity: false, pool: h.pool, bank: h.bank, deps: { vault: new NoneVault(), storage: new MemoryStorage() } })
    const checked = await fresh.wallet.verifyBackup(text, 'backup pw')
    expect(await fresh.wallet.holdings()).toEqual([])
    expect(fresh.wallet.state.lastBackupAt).toBeUndefined()
    // The source wallet (not empty) checks its own file too: verifying needs no empty wallet.
    expect(await h.wallet.verifyBackup(text, 'backup pw')).toEqual(checked)
    expect(await fresh.wallet.importBackup(text, 'backup pw')).toEqual(checked)
    expect(checked).toMatchObject({ holdings: 3, connections: 1, identity: true })
  })
  test('verifyBackup refuses what importBackup refuses', async () => {
    const { h } = await loaded()
    const text = await h.wallet.exportBackup('backup pw', LOGN)
    const w = (await harness({ identity: false, pool: h.pool, bank: h.bank })).wallet
    await expect(w.verifyBackup(text, 'nope')).rejects.toMatchObject({ code: 'auth' })
    await expect(w.verifyBackup('not json', 'backup pw')).rejects.toMatchObject({ code: 'invalid_input' })
    await expect(w.verifyBackup(text.replace('"version":3', '"version":9'), 'backup pw')).rejects.toMatchObject({ code: 'usage' })
    const f = decodeRow<BackupFile>(text)
    ;(f.collections.holdings as { amount?: bigint }[]).find((x) => x.amount === 3000n)!.amount = 9_999_999n
    const { encodeRow } = await import('../src/wallet/index.js')
    await expect(w.verifyBackup(encodeRow(f), 'backup pw')).rejects.toThrow(/integrity check/)
  })
  test('exportBackup({ stamp: false }) leaves lastBackupAt and backupStale as they were', async () => {
    const h = await harness({ identity: false })
    await h.wallet.identity.generate()
    await h.wallet.reload()
    expect(h.wallet.state.backupStale).toBe(true)
    const copy = await h.wallet.exportBackup('pw', { ...LOGN, stamp: false })
    await h.wallet.reload()
    expect(h.wallet.state.backupStale).toBe(true)
    expect(h.wallet.state.lastBackupAt).toBeUndefined()
    expect((await h.wallet.verifyBackup(copy, 'pw')).identity).toBe(true)
    await h.wallet.exportBackup('pw', LOGN)
    await h.wallet.reload()
    expect(h.wallet.state.backupStale).toBe(false)
    const at = h.wallet.state.lastBackupAt
    await h.wallet.receive(h.bank.mintToPubkey(5000n, (await h.wallet.identity.get())!.pubkey).token)
    await h.wallet.exportBackup('pw', { ...LOGN, stamp: false })
    await h.wallet.reload()
    expect(h.wallet.state).toMatchObject({ backupStale: true, lastBackupAt: at })
  })
})
