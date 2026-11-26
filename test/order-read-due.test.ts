import { describe, expect, test } from 'vitest'
import { orderReadDue } from '../src/wallet/orders.js'
import type { PendingCall } from '../src/wallet/model.js'

const call = (over: Partial<PendingCall> & { order?: Partial<NonNullable<PendingCall['order']>> }): PendingCall => {
  const { order, ...rest } = over
  return {
    kind: 'order', state: 'open_order',
    ...(order !== undefined && { order: { payment: 'lightning', payBy: 1000, finished: false, checkedAt: 500, ...order } }),
    ...rest,
  } as unknown as PendingCall
}

describe('orderReadDue: autoSettle reads open orders (NIP-CO §Client Behavior)', () => {
  test('a Lightning order is read every 15 s while the buyer can still pay', () => {
    expect(orderReadDue(call({ order: {} }), 600)).toBe(515)
  })
  test('after pay_by, or for an on-chain order, every minute', () => {
    expect(orderReadDue(call({ order: {} }), 1200)).toBe(560)
    expect(orderReadDue(call({ order: { payment: 'onchain' } }), 600)).toBe(560)
  })
  test('a closed on-chain order every 15 minutes, a finished Lightning one never', () => {
    expect(orderReadDue(call({ order: { payment: 'onchain', finished: true } }), 600)).toBe(500 + 900)
    expect(orderReadDue(call({ order: { finished: true } }), 600)).toBeUndefined()
  })
  test('an order whose reply is not recorded is due now; other calls never', () => {
    expect(orderReadDue(call({}), 42)).toBe(42)
    expect(orderReadDue(call({ state: 'done' }), 42)).toBeUndefined()
    expect(orderReadDue(call({ kind: 'mint' } as Partial<PendingCall>), 42)).toBeUndefined()
  })
})
