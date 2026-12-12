export type EntryKind = "login" | "note" | "file";

export interface AttachmentRef {
  blob_id: string;
  filename: string;
  size: number;
  mime: string;
}

export interface EntrySummary {
  id: string;
  kind: EntryKind;
  name: string;
  username: string;
  websites: string[];
  app: string;
  tags: string[];
  favorite: boolean;
  updated_at: number;
}

export interface CustomFieldView {
  label: string;
  hidden: boolean;
  value?: string;
}

export interface EntryView {
  id: string;
  kind: EntryKind;
  name: string;
  username: string;
  websites: string[];
  app: string;
  tags: string[];
  favorite: boolean;
  created_at: number;
  updated_at: number;
  has_password: boolean;
  has_notes: boolean;
  has_totp: boolean;
  totp_digits: number | null;
  totp_period: number | null;
  recovery_code_count: number;
  custom_fields: CustomFieldView[];
  attachments: AttachmentRef[];
}

export interface TotpRecord {
  secret: string;
  algorithm: "sha1" | "sha256" | "sha512";
  digits: number;
  period: number;
  issuer: string | null;
  account: string;
}

export interface CustomField {
  label: string;
  value: string;
  hidden: boolean;
}

export interface Entry {
  id: string;
  kind: EntryKind;
  name: string;
  username: string;
  password: string;
  websites: string[];
  app: string;
  totp: TotpRecord | null;
  recovery_codes: string[];
  notes: string;
  custom_fields: CustomField[];
  attachments: AttachmentRef[];
  tags: string[];
  favorite: boolean;
  created_at: number;
  updated_at: number;
}

export type SecretField =
  | { field: "password" }
  | { field: "notes" }
  | { field: "totp_secret" }
  | { field: "recovery_code"; index: number }
  | { field: "custom"; index: number };

export interface Generated {
  value: string;
  entropy_bits: number;
}

export interface LockSettings {
  timeout_secs: number;
  lock_on_minimize: boolean;
}

export interface BackupStatus {
  enabled: boolean;
  directory: string;
  rolling_count: number;
  daily_count: number;
  path_missing: boolean;
  show_disabled_notice: boolean;
}

export interface TotpCode {
  code: string;
  seconds_remaining: number;
}

export function blankEntry(): Entry {
  return {
    id: "",
    kind: "login",
    name: "",
    username: "",
    password: "",
    websites: [],
    app: "",
    totp: null,
    recovery_codes: [],
    notes: "",
    custom_fields: [],
    attachments: [],
    tags: [],
    favorite: false,
    created_at: 0,
    updated_at: 0,
  };
}
