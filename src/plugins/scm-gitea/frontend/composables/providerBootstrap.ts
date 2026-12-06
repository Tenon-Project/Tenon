import { GiteaRequestError } from './useGiteaApi.ts'

export const bootstrapStates = ['queued', 'running', 'cleanup_pending', 'completed', 'failed'] as const
export type BootstrapState = typeof bootstrapStates[number]
export interface BootstrapOperation {
  operation_id: string
  state: BootstrapState
  ready: boolean
  attempts: number
  error_code: string
}
export interface BootstrapStatus { ready: boolean; operation: BootstrapOperation | null }

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function fields(value: Record<string, unknown>, expected: readonly string[]): boolean {
  return Object.keys(value).length === expected.length && expected.every(key => Object.prototype.hasOwnProperty.call(value, key))
}

export function parseBootstrapOperation(value: unknown): BootstrapOperation {
  if (!record(value) || !fields(value, ['operation_id', 'state', 'ready', 'attempts', 'error_code'])
      || typeof value.operation_id !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value.operation_id)
      || typeof value.state !== 'string' || !bootstrapStates.some(state => state === value.state)
      || typeof value.ready !== 'boolean' || value.ready !== (value.state === 'completed')
      || typeof value.attempts !== 'number' || !Number.isSafeInteger(value.attempts) || value.attempts < 0
      || typeof value.error_code !== 'string' || !['', 'bootstrap_provision_failed', 'bootstrap_cleanup_failed'].includes(value.error_code)) {
    throw new GiteaRequestError('invalidResponse')
  }
  return { operation_id: value.operation_id, state: value.state as BootstrapState, ready: value.ready, attempts: value.attempts, error_code: value.error_code }
}

export function parseBootstrapStatus(value: unknown): BootstrapStatus {
  if (!record(value) || !fields(value, ['ready', 'operation']) || typeof value.ready !== 'boolean') throw new GiteaRequestError('invalidResponse')
  const operation = value.operation === null ? null : parseBootstrapOperation(value.operation)
  if (value.ready !== (operation?.ready ?? false)) throw new GiteaRequestError('invalidResponse')
  return { ready: value.ready, operation }
}
