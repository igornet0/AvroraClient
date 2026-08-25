import { invoke } from '@tauri-apps/api/core'
import { open } from '@tauri-apps/plugin-dialog'

export type ConnectionKind = 'local' | 'remote'
export type DbLifecycle = 'empty' | 'locked' | 'unlocked' | 'unknown'

export interface InviteV1 {
  version: number
  server: string
  port: number
  bootstrap_token: string
  ca_pem: string
  server_fingerprint: string
}

export interface ConnectionSummary {
  id: string
  label: string
  kind: ConnectionKind
  endpoint: string
  device_id: string | null
  enrolled: boolean
  authenticated: boolean
  db_status: DbLifecycle
  server_fingerprint: string
}

export interface LocalServerStatus {
  initialized: boolean
  running: boolean
  control_port: number
  http_port: number
  data_dir: string
  pid: number | null
}

export interface AuthSetupInfo {
  totp_secret: string
  otpauth_url: string
  qr_png_base64: string | null
}

export interface SecurityStatus {
  connection: ConnectionSummary
  device_id: string
  enrolled: boolean
  session_active: boolean
  keypass_hint: string
  db_status: string
  master_unlocked: boolean
}

export function listConnections() {
  return invoke<ConnectionSummary[]>('list_connections')
}

export function localStatus() {
  return invoke<LocalServerStatus>('local_status')
}

export function localInit(controlPort = 0) {
  return invoke<InviteV1>('local_init', { controlPort })
}

export function localStart() {
  return invoke<void>('local_start')
}

export function localStop() {
  return invoke<void>('local_stop')
}

export function localInvite() {
  return invoke<InviteV1>('local_invite')
}

export function localConnect() {
  return invoke<ConnectionSummary>('local_connect')
}

export function previewInvite(json: string) {
  return invoke<InviteV1>('preview_invite', { json })
}

export function connectWithInvite(json: string) {
  return invoke<ConnectionSummary>('connect_with_invite', { json })
}

export function disconnect(id: string) {
  return invoke<void>('disconnect', { id })
}

export function authSetupBegin(id: string, accessKey: string) {
  return invoke<AuthSetupInfo>('auth_setup_begin', { id, accessKey })
}

export function authSetupConfirm(id: string, accessKey: string, totpCode: string) {
  return invoke<ConnectionSummary>('auth_setup_confirm', {
    id,
    accessKey,
    totpCode,
  })
}

export function authLogin(id: string, accessKey: string, totpCode: string) {
  return invoke<ConnectionSummary>('auth_login', { id, accessKey, totpCode })
}

export function dbStatus(id: string) {
  return invoke<DbLifecycle>('db_status', { id })
}

export function dbCreate(
  id: string,
  usbMount: string,
  masterPassword: string,
  withDemo: boolean,
) {
  return invoke<ConnectionSummary>('db_create', {
    id,
    usbMount,
    masterPassword,
    withDemo,
  })
}

export function unlock(id: string, usbMount: string, masterPassword: string) {
  return invoke<ConnectionSummary>('unlock', { id, usbMount, masterPassword })
}

export function lock(id: string) {
  return invoke<ConnectionSummary>('lock', { id })
}

export function securityStatus(id: string) {
  return invoke<SecurityStatus>('security_status', { id })
}

export function listUsbMounts() {
  return invoke<string[]>('list_usb_mounts')
}

export function readTextFile(path: string) {
  return invoke<string>('read_text_file', { path })
}

export async function pickInviteFile(): Promise<string | null> {
  const selected = await open({
    multiple: false,
    filters: [{ name: 'Invite JSON', extensions: ['json'] }],
  })
  if (!selected || Array.isArray(selected)) return null
  return readTextFile(selected)
}

export function formatFingerprint(hex: string) {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '').toUpperCase()
  const pairs = clean.match(/.{1,2}/g) ?? []
  if (pairs.length <= 8) return pairs.join(':')
  return `${pairs.slice(0, 8).join(':')}…`
}
