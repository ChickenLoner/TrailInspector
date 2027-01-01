import { invoke } from "@tauri-apps/api/core";
import { Channel } from "@tauri-apps/api/core";
import type {
  SearchResult,
  RecordDetail,
  FieldValue,
  IngestProgressEvent,
  TimelineResult,
  FieldValueCount,
  IdentitySummary,
  Alert,
  SessionPage,
  SessionDetail,
  SessionSummary,
  AlertStub,
  IpInfo,
  IpPage,
  AbuseCheckResult,
  OnlineGeoResponse,
  S3Summary,
  ProfileInfo,
  FetchSource,
  FetchSummary,
  AwsCredentialsInput,
} from "../types/cloudtrail";

export async function loadDirectory(
  path: string,
  onProgress: (event: IngestProgressEvent) => void
): Promise<number> {
  const channel = new Channel<IngestProgressEvent>();
  channel.onmessage = onProgress;
  return invoke<number>("load_directory", { path, onProgress: channel });
}

/** Named AWS profiles for the picker. Names and regions only — no secrets. */
export async function listAwsProfiles(): Promise<ProfileInfo[]> {
  return invoke<ProfileInfo[]>("list_aws_profiles");
}

export interface CheckAwsArgs {
  profile?: string;
  credentials?: AwsCredentialsInput;
  region: string;
  source: FetchSource;
  /** Omit for no lower bound. */
  startMs?: number;
  /** Omit for no upper bound. */
  endMs?: number;
  /** Read this bucket directly instead of discovering it via DescribeTrails. */
  bucket?: string;
  /** Key prefix to narrow the listing. Only meaningful with `bucket`. */
  prefix?: string;
  /** `aws --endpoint-url` equivalent, for LocalStack / emulated AWS. */
  endpointUrl?: string;
}

/** List S3 buckets the credentials can see. Needs no DescribeTrails permission. */
export async function listS3Buckets(args: {
  profile?: string;
  credentials?: AwsCredentialsInput;
  region: string;
  endpointUrl?: string;
}): Promise<string[]> {
  return invoke<string[]>("list_s3_buckets", {
    profile: args.profile ?? null,
    credentials: args.credentials ?? null,
    region: args.region,
    endpointUrl: args.endpointUrl ?? null,
  });
}

/**
 * Download and count everything the credentials can see, without loading it.
 *
 * This pages through the full result set, so the returned count is exact. The
 * bytes are staged on the backend, which makes the subsequent `pullStaged` free.
 */
export async function checkAws(
  args: CheckAwsArgs,
  onProgress: (event: IngestProgressEvent) => void
): Promise<FetchSummary> {
  const channel = new Channel<IngestProgressEvent>();
  channel.onmessage = onProgress;
  return invoke<FetchSummary>("check_aws", {
    profile: args.profile ?? null,
    credentials: args.credentials ?? null,
    region: args.region,
    source: args.source,
    startMs: args.startMs ?? null,
    endMs: args.endMs ?? null,
    bucket: args.bucket ?? null,
    prefix: args.prefix ?? null,
    endpointUrl: args.endpointUrl ?? null,
    onProgress: channel,
  });
}

/** Load the staged download into the analysis views. No network access. */
export async function pullStaged(
  onProgress: (event: IngestProgressEvent) => void
): Promise<number> {
  const channel = new Channel<IngestProgressEvent>();
  channel.onmessage = onProgress;
  return invoke<number>("pull_staged", { onProgress: channel });
}

/** Forget cached credentials and delete any staged download. */
export async function clearAwsCache(): Promise<void> {
  return invoke<void>("clear_aws_cache");
}

/** Whether credentials are cached. Returns a bool, never the values. */
export async function hasCachedAwsCredentials(): Promise<boolean> {
  return invoke<boolean>("has_cached_aws_credentials");
}

export async function getRecordById(id: number): Promise<RecordDetail | null> {
  return invoke<RecordDetail | null>("get_record_by_id", { id });
}

export async function search(
  page: number = 0,
  pageSize: number = 100,
  query?: string
): Promise<SearchResult> {
  return invoke<SearchResult>("search", { page, pageSize, query: query ?? null });
}

export async function getFieldValues(
  field: string,
  topN: number = 20
): Promise<FieldValue[]> {
  return invoke<FieldValue[]>("get_field_values", { field, topN });
}

export async function getTimeline(
  query?: string,
  bucketCount?: number
): Promise<TimelineResult> {
  return invoke<TimelineResult>("get_timeline", {
    query: query ?? null,
    bucketCount: bucketCount ?? null,
  });
}

export async function getTopFields(
  field: string,
  query?: string,
  topN?: number
): Promise<FieldValueCount[]> {
  return invoke<FieldValueCount[]>("get_top_fields", {
    field,
    query: query ?? null,
    topN: topN ?? null,
  });
}

export async function getIdentitySummary(
  arn: string,
  page?: number,
  pageSize?: number,
  startMs?: number,
  endMs?: number,
): Promise<IdentitySummary> {
  return invoke<IdentitySummary>("get_identity_summary_cmd", {
    arn,
    page: page ?? null,
    pageSize: pageSize ?? null,
    startMs: startMs ?? null,
    endMs: endMs ?? null,
  });
}

export async function runDetections(startMs?: number, endMs?: number): Promise<Alert[]> {
  return invoke<Alert[]>("run_detections", {
    startMs: startMs ?? null,
    endMs: endMs ?? null,
  });
}

export async function listSessions(
  page: number = 0,
  pageSize: number = 50,
  sortBy: string = "first",
  filterIdentity?: string,
  filterIp?: string,
  startMs?: number,
  endMs?: number,
): Promise<SessionPage> {
  return invoke<SessionPage>("list_sessions", {
    page,
    pageSize,
    sortBy,
    filterIdentity: filterIdentity ?? null,
    filterIp: filterIp ?? null,
    startMs: startMs ?? null,
    endMs: endMs ?? null,
  });
}

export async function getSessionAlerts(sessionId: number): Promise<AlertStub[]> {
  return invoke<AlertStub[]>("get_session_alerts", { sessionId });
}

export async function getAlertSessions(ruleId: string): Promise<SessionSummary[]> {
  return invoke<SessionSummary[]>("get_alert_sessions", { ruleId });
}

export async function getSessionDetail(
  sessionId: number,
  eventsPage: number = 0,
  eventsPageSize: number = 50,
): Promise<SessionDetail> {
  return invoke<SessionDetail>("get_session_detail", { sessionId, eventsPage, eventsPageSize });
}

export async function loadGeoipDb(
  geoPath?: string,
  asnPath?: string,
): Promise<string> {
  return invoke<string>("load_geoip_db", {
    geoPath: geoPath ?? null,
    asnPath: asnPath ?? null,
  });
}

export async function lookupIp(ip: string): Promise<IpInfo | null> {
  return invoke<IpInfo | null>("lookup_ip", { ip });
}

export async function listIps(
  page: number = 0,
  pageSize: number = 100,
  sortBy: string = "events",
  filterCountry?: string,
  startMs?: number,
  endMs?: number,
): Promise<IpPage> {
  return invoke<IpPage>("list_ips", {
    page,
    pageSize,
    sortBy,
    filterCountry: filterCountry ?? null,
    startMs: startMs ?? null,
    endMs: endMs ?? null,
  });
}

/** Call only after the user explicitly opts in to HTTP lookup for these IPs. */
export async function geoLookupOnline(ips: string[], confirmed: boolean): Promise<OnlineGeoResponse> {
  return invoke<OnlineGeoResponse>("geo_lookup_online", { ips, confirmed });
}

export async function checkAbuseIpdb(apiKey: string, ip: string): Promise<AbuseCheckResult> {
  return invoke<AbuseCheckResult>("check_abuseipdb", { apiKey, ip });
}

export async function getS3Summary(startMs?: number, endMs?: number, bucket?: string, ip?: string, identity?: string): Promise<S3Summary> {
  return invoke<S3Summary>("get_s3_summary", {
    startMs: startMs ?? null,
    endMs: endMs ?? null,
    bucket: bucket ?? null,
    ip: ip ?? null,
    identity: identity ?? null,
  });
}

export async function getCustomRuleErrors(): Promise<string[]> {
  return invoke<string[]>("get_custom_rule_errors");
}

export async function reloadCustomRules(): Promise<string[]> {
  return invoke<string[]>("reload_custom_rules");
}

export async function openRulesFile(): Promise<void> {
  return invoke<void>("open_rules_file");
}

export async function exportCsv(query: string, path: string): Promise<void> {
  return invoke<void>("export_csv", { query, path });
}

export async function exportJson(query: string, path: string): Promise<void> {
  return invoke<void>("export_json", { query, path });
}
