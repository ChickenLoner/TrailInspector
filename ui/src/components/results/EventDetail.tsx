import { useState, useEffect, type ReactNode } from "react";
import type { RecordRow, RecordDetail, IpInfo } from "../../types/cloudtrail";
import { lookupIp, getRecordById } from "../../lib/tauri";
import { useLatestRequest } from "../../lib/useLatest";
import { useResizableWidth } from "../../lib/useResizableWidth";
import { ResizeHandle } from "../layout/ResizeHandle";
import { JsonView } from "./JsonView";

const WIDTH_KEY = "trailinspector_event_detail_width";
const DEFAULT_WIDTH = 420;
const MIN_WIDTH = 280;
const MAX_WIDTH = 1400;

function useEventDetailWidth() {
  return useResizableWidth(WIDTH_KEY, DEFAULT_WIDTH, MIN_WIDTH, MAX_WIDTH);
}

function countryFlag(code?: string | null): string {
  if (!code || code.length !== 2) return "";
  const base = 0x1F1E6 - 65;
  return String.fromCodePoint(base + code.toUpperCase().charCodeAt(0))
    + String.fromCodePoint(base + code.toUpperCase().charCodeAt(1));
}

interface Props {
  record: RecordRow | null;
  onClose: () => void;
}

export function EventDetail({ record, onClose }: Props) {
  const [geoInfo, setGeoInfo] = useState<IpInfo | null>(null);
  const [detail, setDetail] = useState<RecordDetail | null>(null);
  // Clicking row A then row B quickly must not show A's payload under B's header.
  const beginGeo = useLatestRequest();
  const beginDetail = useLatestRequest();
  const { width, setWidth, reset, paneProps } = useEventDetailWidth();

  useEffect(() => {
    setGeoInfo(null);
    const isCurrent = beginGeo();
    if (record?.sourceIPAddress) {
      lookupIp(record.sourceIPAddress)
        .then((g) => { if (isCurrent()) setGeoInfo(g); })
        .catch(() => {});
    }
  }, [record?.sourceIPAddress, beginGeo]);

  // Load full raw payload on demand when a record is selected
  useEffect(() => {
    setDetail(null);
    const isCurrent = beginDetail();
    if (record?.id != null) {
      getRecordById(record.id)
        .then((d) => { if (isCurrent()) setDetail(d); })
        .catch(() => {});
    }
  }, [record?.id, beginDetail]);

  if (!record) return null;

  const flag = countryFlag(geoInfo?.countryCode);
  const geoLabel = geoInfo
    ? [
        flag ? `${flag} ` : "",
        geoInfo.countryName ?? geoInfo.countryCode ?? "",
        geoInfo.city ? `, ${geoInfo.city}` : "",
        geoInfo.asnOrg ? ` · ${geoInfo.asnOrg}` : "",
      ].join("")
    : null;

  return (
    <div
      {...paneProps}
      className="flex flex-col"
      style={{
        position: 'relative',
        width,
        minWidth: width,
        background: 'var(--bg-secondary)',
        borderLeft: '1px solid var(--border)',
      }}
    >
      <ResizeHandle edge="left" width={width} onResize={setWidth} onReset={reset} />
      {/* Header */}
      <div
        className="flex items-center justify-between px-3 flex-shrink-0"
        style={{ height: 36, borderBottom: '1px solid var(--border)' }}
      >
        <span className="text-xs font-semibold" style={{ color: 'var(--text-bright)' }}>
          {record.eventName}
        </span>
        <button
          onClick={onClose}
          className="text-xs px-2 py-0.5 rounded"
          style={{ background: 'var(--bg-tertiary)', border: '1px solid var(--border)', color: 'var(--text-secondary)', cursor: 'pointer' }}
        >
          ✕
        </button>
      </div>

      {/* Summary fields */}
      <div className="px-3 py-2 flex-shrink-0" style={{ borderBottom: '1px solid var(--border)' }}>
        <Field label="Time" value={record.eventTime} />
        <Field label="Source" value={record.eventSource} />
        <Field label="Region" value={record.awsRegion} />
        <Field label="User" value={record.userName ?? record.userArn ?? "—"} />
        <Field label="IP" value={record.sourceIPAddress ?? "—"} />
        {geoLabel && <Field label="Geo" value={geoLabel} />}
        {record.errorCode && <Field label="Error" value={record.errorCode} error />}
      </div>

      {/* Raw JSON */}
      <div className="flex-1 overflow-auto p-3">
        <p className="text-xs mb-2" style={{ color: 'var(--text-secondary)' }}>Raw Event</p>
        <pre
          className="json-view text-xs rounded p-2 overflow-auto"
          style={{
            background: 'var(--bg-primary)',
            border: '1px solid var(--border)',
            color: 'var(--text-primary)',
            whiteSpace: 'pre-wrap',
            overflowWrap: 'anywhere',
          }}
        >
          {detail ? <JsonView value={detail.raw} /> : "Loading…"}
        </pre>
      </div>
    </div>
  );
}

/**
 * Stand-in shown while a record loads, sized and limited exactly like the
 * event detail pane so the layout doesn't jump when the record arrives.
 */
export function EventDetailPlaceholder({ children }: { children?: ReactNode }) {
  const { width, paneProps } = useEventDetailWidth();
  return (
    <div
      {...paneProps}
      style={{
        width,
        minWidth: width,
        flexShrink: 0,
        borderLeft: "1px solid var(--border)",
        background: "var(--bg-secondary)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        color: "var(--text-secondary)",
        fontSize: 12,
      }}
    >
      {children}
    </div>
  );
}

function Field({ label, value, error }: { label: string; value: string; error?: boolean }) {
  return (
    <div className="flex gap-2 mb-1 text-xs">
      <span className="flex-shrink-0" style={{ width: 60, color: 'var(--text-secondary)' }}>{label}</span>
      <span style={{ color: error ? 'var(--accent-red)' : 'var(--text-primary)', wordBreak: 'break-all' }}>{value}</span>
    </div>
  );
}
