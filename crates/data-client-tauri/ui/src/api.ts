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

export interface AvroraBackupItem {
  backup_id: string
  checkpoint_sequence: number
  created_at: string
  valid: boolean
  state: string
}

export function avroraBackupCreate(id: string, backupId: string, includeRowstore = false) {
  return invoke<[string, number]>('avrora_backup_create', {
    id,
    backupId,
    includeRowstore,
  })
}

export function avroraBackupList(id: string) {
  return invoke<AvroraBackupItem[]>('avrora_backup_list', { id })
}

export function avroraBackupVerify(id: string, backupId: string) {
  return invoke<[number, boolean, string[]]>('avrora_backup_verify', { id, backupId })
}

export function avroraBackupRestore(id: string, backupId: string, targetId: string) {
  return invoke<number>('avrora_backup_restore', { id, backupId, targetId })
}

export function avroraBackupRecover(id: string, targetId: string) {
  return invoke<number>('avrora_backup_recover', { id, targetId })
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

// ─── Phase 7.7.7 — dmc-client thin adapter (no Master Key / DEK in TS) ───

export type DmcConnectionUi = 'disconnected' | 'connected'
export type DmcVaultStatusUi = 'locked' | 'unlocked'

export interface DmcClientUiState {
  connection: DmcConnectionUi
  authenticated: boolean
  vault: DmcVaultStatusUi | null
}

export interface DmcSessionInfo {
  session_id: string
  identity_id: string
}

export interface DmcQueryResult {
  columns: string[]
  rows: { cells: { value: string; is_null: boolean }[] }[]
}

export type DmcConnectRequest =
  | { mode: 'local'; socket: string }
  | {
      mode: 'remote'
      host: string
      port: number
      ca_pem: string
      server_name?: string
      development?: boolean
    }

export interface DmcFrontendError {
  code:
    | 'NotConnected'
    | 'AuthenticationFailed'
    | 'SessionInvalid'
    | 'VaultLocked'
    | 'UnlockFailed'
    | 'AuthorizationDenied'
    | 'InvalidSql'
    | 'TransactionConflict'
    | 'TransportError'
    | 'BackupInvalid'
    | 'BackupTargetNotEmpty'
    | 'RecoveryNotReady'
    | 'BackupNotFound'
    | 'InternalError'
  message: string
}

export interface DmcBackupInfo {
  backup_id: string
  checkpoint_sequence: number
  created_at: string
  valid: boolean
  state: string
}

export interface DmcBackupCreateResult {
  backup_id: string
  checkpoint_sequence: number
}

export interface DmcBackupVerifyResult {
  backup_id: string
  checkpoint_sequence: number
  valid: boolean
  errors: string[]
}

export interface DmcBackupRestoreResult {
  backup_id: string
  target_id: string
  checkpoint_sequence: number
  vault_locked: boolean
  sessions_invalid: boolean
}

export interface DmcBackupRecoverResult {
  target_id: string
  checkpoint_sequence: number
  state: string
  vault_locked: boolean
  sessions_invalid: boolean
}

export interface DmcBackupStatusResult {
  target_id: string
  state: string
  checkpoint_sequence: number
  vault_locked: boolean
  sessions_invalid: boolean
}

export function dmcConnect(request: DmcConnectRequest) {
  return invoke<DmcClientUiState>('dmc_connect', { request })
}

export function dmcDisconnect() {
  return invoke<DmcClientUiState>('dmc_disconnect')
}

export function dmcReconnect() {
  return invoke<DmcClientUiState>('dmc_reconnect')
}

export function dmcReconcile() {
  return invoke<DmcClientUiState>('dmc_reconcile')
}

/** Install sealed KeyPass directory — never Master Key. */
export function dmcInstallKeypass(dir: string) {
  return invoke<void>('dmc_install_keypass', { dir })
}

export function dmcAuthenticate(identityName: string, password: string) {
  return invoke<DmcSessionInfo>('dmc_authenticate', { identityName, password })
}

export function dmcLogout() {
  return invoke<DmcClientUiState>('dmc_logout')
}

export function dmcVaultStatus() {
  return invoke<DmcVaultStatusUi>('dmc_vault_status')
}

/** Password only — Master Key never crosses the TS boundary. */
export function dmcVaultUnlock(password: string) {
  return invoke<DmcVaultStatusUi>('dmc_vault_unlock', { password })
}

export function dmcVaultLock() {
  return invoke<DmcVaultStatusUi>('dmc_vault_lock')
}

export function dmcSqlExecute(sql: string) {
  return invoke<void>('dmc_sql_execute', { sql })
}

export function dmcSqlQuery(sql: string) {
  return invoke<DmcQueryResult>('dmc_sql_query', { sql })
}

export function dmcClientState() {
  return invoke<DmcClientUiState>('dmc_client_state')
}

export function dmcDefaultSocket() {
  return invoke<string>('dmc_default_socket')
}

/** Thin backup adapters — Core/SDK owns verify/restore/recover semantics. */
export function dmcBackupCreate(backupId: string, includeRowstore = false) {
  return invoke<DmcBackupCreateResult>('dmc_backup_create', {
    backupId,
    includeRowstore,
  })
}

export function dmcBackupVerify(backupId: string) {
  return invoke<DmcBackupVerifyResult>('dmc_backup_verify', { backupId })
}

export function dmcBackupList() {
  return invoke<DmcBackupInfo[]>('dmc_backup_list')
}

export function dmcBackupRestore(backupId: string, targetId: string) {
  return invoke<DmcBackupRestoreResult>('dmc_backup_restore', { backupId, targetId })
}

export function dmcBackupRecover(targetId: string) {
  return invoke<DmcBackupRecoverResult>('dmc_backup_recover', { targetId })
}

export function dmcBackupStatus(targetId: string) {
  return invoke<DmcBackupStatusResult>('dmc_backup_status', { targetId })
}
