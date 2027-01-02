import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { version as packageVersion } from "../package.json";
import { Icon, Lamp, type IconName, type LampTone } from "./icons";
import type {
  AppSnapshot,
  ConnectivityDiagnosis,
  FirewallInfo, DrillResult,
  CheckItem,
  IpRiskReport,
  HistoryRecord,
  NotificationStatus,
  LockLevel,
  RebootPolicy,
  TargetPolicy,
  TargetObservation,
  UpdateSnapshot,
  WatchTarget,
} from "./types";

type ActiveTab = "home" | "history" | "verify" | "drills" | "settings";
type ModalKind =
  | null
  | { type: "force_lock"; warnCount: number; probeId: number }
  | { type: "manual_recover"; probeId: number; incidentRevision: number }
  | { type: "unlock"; refreshError?: string }
  | { type: "clear"; drill: boolean }
  | { type: "offline_rescue" }
  | { type: "rebind" }
  | { type: "hard_block" }
  | { type: "uninstall_service" };

const GITHUB_REPO_URL = "https://github.com/icesword0760/VaneLock";
const APP_VERSION = `v${packageVersion}`;

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

const drills = [
  [
    "run_drill_verify_firewall",
    "检查防火墙是否真已生效",
    "去系统底层复查一遍，确认防裸连规则确实挂在系统里、没被系统吞掉。",
    "检查生效",
  ],
  [
    "run_drill_leak_probe",
    "模拟 Clash 崩溃，测会不会漏真 IP",
    "先手动关掉 Clash 的虚拟网卡（TUN）或退出 Clash，再点右侧按钮。软件会进行有限范围的直连测试，超时或无响应不能单独证明数据没有发出。",
    "开始测漏",
  ],
  [
    "run_drill_disarm_verify",
    "关闭防火墙，验证干净恢复原网",
    "演习结束点这里：撤掉 VaneLock 保护及其残留记录（锁定中会同时解锁），回读结果以本次报告为准。macOS 撤防会清空专用锚点，其他网络软件的动态规则仍需单独核验。",
    "关闭并复查",
  ],
] as const;
const resultNames = { passed: "通过", failed: "未通过", leaked: "发现漏网", not_armed: "未开启", need_clash_off: "请先关掉 Clash TUN" };

// Precomputed 72 precision bezel ticks (every 5°, major tick every 30°) for razor-sharp SVG rendering on macOS & Windows
const DIAL_TICKS = Array.from({ length: 72 }, (_, i) => {
  const rad = ((i * 5 - 90) * Math.PI) / 180;
  const major = i % 6 === 0;
  const r1 = major ? 123.5 : 125;
  const r2 = 129.5;
  return {
    i,
    major,
    x1: Number((132 + r1 * Math.cos(rad)).toFixed(2)),
    y1: Number((132 + r1 * Math.sin(rad)).toFixed(2)),
    x2: Number((132 + r2 * Math.cos(rad)).toFixed(2)),
    y2: Number((132 + r2 * Math.sin(rad)).toFixed(2)),
  };
});

function formatIncidentTime(value: string | null | undefined): string {
  if (!value) return "未记录";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "时间未知" : date.toLocaleString();
}

function isRouteOnlyTarget(t?: WatchTarget | null) {
  return t?.policy === "route_only";
}

function exitChipLabel(obs?: TargetObservation) {
  if (obs?.directDetected) return "检测到直连";
  if (obs?.evidence === "a" && obs.maskedIp) return obs.maskedIp;
  if (obs?.evidence === "b") {
    return obs.proxyChain[0] ?? "路由已确认";
  }
  return obs?.evidence === "c" ? "暂无流量" : "路由未知";
}

function exitHeaderLabel(t?: WatchTarget | null, obs?: TargetObservation) {
  if (obs?.directDetected) return "检测到直连";
  if (obs?.evidence === "a" && obs.maskedIp) return `实测出口 ${obs.maskedIp}`;
  if (obs?.evidence === "b") {
    const leaf = obs.proxyChain[0];
    if (isRouteOnlyTarget(t)) {
      return leaf ? `路由守卫 · ${leaf}` : "路由已确认";
    }
    return leaf ? `节点 ${leaf}（IP 未回显）` : "节点已确认";
  }
  return obs?.evidence === "c" ? "暂无流量" : "路由未知";
}

type SnapshotActions = {
  acceptSnapshot: (snapshot: AppSnapshot) => void;
  showToast: (message: string) => void;
};

const notificationLabels = {
  authorized: "已授权",
  provisional: "临时授权",
  denied: "已拒绝",
  not_determined: "尚未授权",
  unavailable: "不可用",
};

function WatchPreferences({ snap, acceptSnapshot, showToast }: SnapshotActions & { snap: AppSnapshot }) {
  const [status, setStatus] = useState<NotificationStatus | null>(null);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");
  const requestSeq = useRef(0);
  const refresh = useCallback(async (request = false) => {
    const seq = ++requestSeq.current;
    try {
      const current = await invoke<NotificationStatus>(request ? "request_notifications" : "notification_status");
      if (seq === requestSeq.current) setStatus(current);
      return current;
    } catch (e) {
      if (seq === requestSeq.current) setStatus({ authorization: "unavailable", banners: false, error: String(e) });
      return null;
    }
  }, []);

  useEffect(() => {
    const check = () => void refresh();
    check();
    window.addEventListener("focus", check);
    return () => {
      ++requestSeq.current;
      window.removeEventListener("focus", check);
    };
  }, [refresh, snap.session?.sessionId]);

  const perform = async (operation: () => Promise<void>) => {
    if (working) return;
    setWorking(true);
    setError("");
    try {
      await operation();
    } catch (e) {
      setError(String(e));
    } finally {
      setWorking(false);
    }
  };
  const save = (notificationsEnabled: boolean, retentionDays: number) => perform(async () => {
    const next = await invoke<AppSnapshot>("set_monitor_preferences", { notificationsEnabled, retentionDays });
    acceptSnapshot(next);
    if (notificationsEnabled && !snap.notificationsEnabled) {
      const current = await refresh();
      if (current?.authorization === "not_determined") await refresh(true);
    }
  });

  const authorized = status?.authorization === "authorized" || status?.authorization === "provisional";
  return (
    <section className="sec-box watch-preferences" aria-label="监测提醒与记录">
      <div className="trow">
        <div>
          <strong>异常通知</strong>
          <p className="trow-sub">
            系统权限 {status ? notificationLabels[status.authorization] : "查询中…"}
            {authorized && snap.os !== "windows" && (status.banners ? " · 横幅已开启" : " · 横幅关闭")}
          </p>
        </div>
        <button className={snap.notificationsEnabled ? "sw on" : "sw"} role="switch"
          aria-label="异常通知" aria-checked={snap.notificationsEnabled} disabled={working}
          onClick={() => void save(!snap.notificationsEnabled, snap.retentionDays)} />
      </div>
      <div className="watch-notifications">
        <p className="trow-sub">
          {!snap.notificationsEnabled || !authorized
            ? `关闭通知或未获授权时，${snap.os === "windows" ? "托盘" : "菜单栏"}和本地记录仍会提示异常。`
            : "专注模式和锁屏设置可能影响通知显示。"}
        </p>
        <div className="drill-actions">
          {status?.authorization === "not_determined" && (
            <button className="btn" disabled={working} onClick={() => void perform(async () => { await refresh(true); })}>申请权限</button>
          )}
          <button className="btn" disabled={working} onClick={() => void perform(async () => {
            if (status?.authorization === "not_determined") await refresh(true);
            try {
              await invoke("test_notification");
              showToast("已提交测试通知，请检查横幅或通知中心");
            } finally {
              await refresh();
            }
          })}>发送测试通知</button>
          <button className="btn" disabled={working} onClick={() => void perform(() => invoke<void>("open_notification_settings"))}>
            打开系统通知设置
          </button>
        </div>
        {(error || status?.error) && <p role="alert" className="watch-error">{error || status?.error}</p>}
      </div>
      <div className="trow">
        <div>
          <strong>本地记录保留时间</strong>
          <p className="trow-sub">缩短期限会清理过期记录，进行中的事件会保留。</p>
        </div>
        <select className="select-field" aria-label="本地记录保留时间" disabled={working}
          value={snap.retentionDays} onChange={(e) => void save(snap.notificationsEnabled, Number(e.target.value))}>
          {[7, 30, 90].map(days => <option key={days} value={days}>{days} 天</option>)}
        </select>
      </div>
    </section>
  );
}

const recordStates = {
  active: "正在偏离",
  recovering: "正在确认恢复",
  idle_unconfirmed: "等待新流量验证",
  recovered: "已恢复",
  interrupted: "已中断，恢复未确认",
};

function localDay(value: number) {
  const d = new Date(value);
  return [d.getFullYear(), String(d.getMonth() + 1).padStart(2, "0"), String(d.getDate()).padStart(2, "0")].join("-");
}

function recordTime(value: number, day: string) {
  const date = localDay(value);
  const clock = new Date(value).toTimeString().slice(0, 8);
  return date === day ? clock : date + " " + clock;
}

function observedDuration(ms: number) {
  const seconds = Math.floor(ms / 1000);
  if (ms > 0 && !seconds) return "不足 1 秒";
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor(seconds / 60) % 60;
  return (hours ? hours + " 小时 " : "") + (minutes ? minutes + " 分 " : "") + seconds % 60 + " 秒";
}

function cleanSegmentDetail(detail: string) {
  return detail.replace(/\s*[、·](?:\s*[、·])+\s*/g, " · ")
    .replace(/^[\s、·]+|[\s、·]+$/g, "").trim();
}

function historyDisplayRecord(record: HistoryRecord): HistoryRecord {
  if (record.targetId !== "__controller") return record;
  // Legacy health records cannot establish whether the interface was actually offline.
  const legacyText = (text: string) => text
    .replace(/监测能力(?:失效)?/g, "监测状态")
    .replace(/无法核验出口/g, "出口待复核");
  return {
    ...record,
    targetNameSnapshot: "Clash 状态",
    expectedSnapshot: legacyText(record.expectedSnapshot),
    actualFirst: legacyText(record.actualFirst),
    actualLatest: legacyText(record.actualLatest),
    evidence: legacyText(record.evidence),
    reason: legacyText(record.reason),
    segments: record.segments.map(part => ({
      ...part,
      actual: legacyText(part.actual),
      evidence: legacyText(part.evidence),
      detail: cleanSegmentDetail(legacyText(part.detail)),
    })),
  };
}

function formatHistoryTimeline(r: HistoryRecord, day: string) {
  const start = recordTime(r.startedAt, day);
  const observation = r.observedMs > 0
    ? `累计观测异常 ${observedDuration(r.observedMs)}`
    : `命中 ${r.observations} 次`;
  const stateLabel = {
    active: "异常仍在观测中",
    recovering: "异常已暂停，正在确认恢复",
    idle_unconfirmed: "异常连接已结束，等待新流量验证",
    interrupted: "监测已中断，恢复未确认",
    recovered: "确认恢复",
  }[r.state];
  const end = r.endedAt === null ? "" : `${recordTime(r.endedAt, day)} `;
  return `${start} 发现 · ${observation} · ${end}${stateLabel}`;
}

function isForegroundScan(snapshot: AppSnapshot | null) {
  return snapshot?.probeState === "scanning" && !snapshot.backgroundScan;
}

function HistoryDetails({ record, day }: { record: HistoryRecord; day: string }) {
  const [expanded, setExpanded] = useState(false);
  return (
    <details onToggle={event => setExpanded(event.currentTarget.open)}>
      <summary>变化明细{record.segments.length > 0 && "（" + record.segments.length + " 段）"}</summary>
      {expanded && (
        <>
          <p>首次观测 {record.actualFirst} · 最近观测 {recordTime(record.lastSeenAt, day)}{record.hasGap ? " · 期间存在采样间隔" : ""}</p>
          {record.configRestoredAt !== null && <p>配置切回 {recordTime(record.configRestoredAt, day)}</p>}
          {record.connectionsEndedAt !== null && <p>异常连接结束 {recordTime(record.connectionsEndedAt, day)}</p>}
          {record.segments.map((part, i) => {
            const clean = cleanSegmentDetail(part.detail);
            return (
              <div key={i} className="history-segment">
                <time>{recordTime(part.at, day)}</time>
                <div><strong>{part.actual}</strong><p className="trow-sub">{part.evidence}{clean && " · " + clean}</p></div>
              </div>
            );
          })}
        </>
      )}
    </details>
  );
}

function historyExitLabel(record: HistoryRecord) {
  if (record.targetId === "__controller") return "监测状态";
  if (record.evidence === "预计路由变化") return "预计出口";
  if (record.evidence === "探针 IP 偏离" || record.evidence === "出口 IP 不稳定") return "探针出口";
  return record.segments.length > 1 ? "最近出口" : "实际出口";
}

type HistoryAction = "read" | "read_all" | "ignore" | "delete" | "clear";

const HistoryPanel = memo(function HistoryPanel({ revision, unread, acceptSnapshot, showToast }: SnapshotActions & { revision: number; unread: number }) {
  const [records, setRecords] = useState<HistoryRecord[] | null>(null);
  const [filter, setFilter] = useState("");
  const [limit, setLimit] = useState(30);
  const [working, setWorking] = useState(false);
  const [confirm, setConfirm] = useState<{ id: string | null } | null>(null);
  const [error, setError] = useState("");
  const [retry, setRetry] = useState(0);
  const [today, setToday] = useState(() => localDay(Date.now()));
  const [manualCopy, setManualCopy] = useState<{ id: string; text: string } | null>(null);

  useEffect(() => {
    const next = new Date();
    next.setHours(24, 0, 0, 0);
    const refreshDay = () => setToday(localDay(Date.now()));
    const timer = window.setTimeout(refreshDay, Math.max(1, next.getTime() - Date.now()));
    window.addEventListener("focus", refreshDay);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", refreshDay);
    };
  }, [today]);

  useEffect(() => {
    let disposed = false;
    void invoke<HistoryRecord[]>("history_list").then((list) => {
      if (disposed) return;
      setError("");
      setRecords(list.map(historyDisplayRecord));
      setFilter(old => old && !list.some(r => r.targetId === old) ? "" : old);
    }).catch(e => {
      if (!disposed) setError(String(e));
    });
    return () => { disposed = true; };
  }, [revision, retry]);

  const act = async (action: HistoryAction, id: string | null = null) => {
    if (working) return;
    setWorking(true);
    try {
      const updated = await invoke<AppSnapshot>("history_action", { action, id });
      acceptSnapshot(updated);
      setConfirm(null);
      if (action === "delete" || action === "clear") setManualCopy(null);
    } catch (e) {
      showToast("记录操作失败，" + String(e));
    } finally {
      setWorking(false);
    }
  };

  const copy = async (id: string) => {
    setManualCopy(null);
    const recap = invoke<string>("history_recap", { id });
    try {
      // WebKit requires initiating the clipboard write in the click handler.
      if (typeof ClipboardItem !== "undefined" && navigator.clipboard?.write) {
        const data = recap.then(text => new Blob([text], { type: "text/plain" }));
        await navigator.clipboard.write([new ClipboardItem({ "text/plain": data })]);
      } else {
        await navigator.clipboard.writeText(await recap);
      }
      showToast("已复制脱敏复盘");
    } catch {
      try {
        setManualCopy({ id, text: await recap });
        showToast("无法写入剪贴板，请手动复制脱敏文本");
      } catch (e) {
        showToast("无法生成复盘，" + String(e));
      }
    }
  };

  const targets = new Map<string, string>();
  const names = new Map<string, number>();
  const groups = new Map<string, HistoryRecord[]>();
  let matches = 0;
  for (const record of records ?? []) {
    if (!targets.has(record.targetId)) {
      const name = record.targetNameSnapshot;
      const occurrence = (names.get(name) ?? 0) + 1;
      names.set(name, occurrence);
      targets.set(record.targetId, occurrence === 1 ? name : name + "（同名 " + occurrence + "）");
    }
    if (filter && record.targetId !== filter) continue;
    if (++matches > limit) continue;
    const day = localDay(record.startedAt);
    if (!groups.has(day)) groups.set(day, []);
    groups.get(day)!.push(record);
  }
  const now = new Date();
  const yesterday = localDay(now.setDate(now.getDate() - 1));

  const deletion = (id: string | null) => (
    <div className="history-confirm" role="group" aria-label="确认删除">
      <p>{id === null ? "清空所有目标的记录？" : "删除这条记录？"}无法撤销，当前基准和监测状态不变。</p>
      <button className="btn" disabled={working} onClick={() => setConfirm(null)}>取消</button>
      <button className="btn btn-danger" disabled={working} onClick={() => void act(id === null ? "clear" : "delete", id)}>
        {id === null ? "确认清空" : "确认删除"}
      </button>
    </div>
  );
  return (
    <div className="history-panel">
      <div className="page-title-row">
        <h1 className="page-title"><Icon name="clock" size={15} />监测记录</h1>
        <select className="select-field" aria-label="按目标筛选" value={filter}
          onChange={e => { setFilter(e.target.value); setConfirm(null); setLimit(30); }}>
          <option value="">全部目标</option>
          {Array.from(targets, ([id, name]) => <option key={id} value={id}>{name}</option>)}
        </select>
      </div>
      <div className="history-toolbar">
        <span>{filter ? "筛选出 " + matches : "共 " + (records?.length ?? "–")} 条 · 全部未读 {unread} 条</span>
        <button className="btn-link" onClick={() => void act("read_all")} disabled={working || !unread}>全部已读</button>
        <button className="btn-link btn-link-danger" data-destructive="true" disabled={working || !records?.length}
          onClick={() => setConfirm({ id: null })}>清空历史</button>
      </div>
      {confirm?.id === null && deletion(null)}
      {error ? (
        <div className="watch-error" role="alert">记录读取失败，{error} <button className="btn" onClick={() => setRetry(n => n + 1)}>重试</button></div>
      ) : !records ? (
        <p className="history-empty">正在读取本地记录…</p>
      ) : !matches && (
        <div className="history-empty">
          <Icon name="clock" size={24} />
          <h2>暂无监测记录</h2>
          <p>开始监测后，出口变化和监测中断会记录在这里。</p>
        </div>
      )}
      {Array.from(groups, ([day, items]) => (
        <section key={day}>
          <h2 className="sec-hd">{day === today ? "今天" : day === yesterday ? "昨天" : day}</h2>
          {items.map(r => (
            <article key={r.id} className="sec-box history-card">
              <header>
                {r.readAt === null && r.ignoredAt === null && <span className="history-unread" aria-label="未读" role="img" />}
                <strong>{r.targetNameSnapshot}</strong>
                {r.direct && <span className="tag tag-fail">含 DIRECT</span>}
                {r.ignoredAt !== null && <span className="tag tag-pending">已忽略</span>}
                <span className={"tag " + (r.state === "recovered" ? "tag-pass" : r.state === "active" && r.targetId !== "__controller" ? "tag-fail" : "tag-warn")}>
                  {r.state === "active" && r.targetId === "__controller" ? "监测失效" : recordStates[r.state]}
                </span>
              </header>
              <div className="history-route">
                <div><small>当时基准</small>{r.expectedSnapshot}</div>
                <Icon name="arrowRight" size={15} />
                <div><small>{historyExitLabel(r)}</small>{r.actualLatest}</div>
              </div>
              <p>{r.reason.includes(r.evidence) ? r.reason : r.evidence + (r.reason ? " · " + r.reason : "")}</p>
              {r.targetId !== "__controller" && r.segments[0]?.detail && cleanSegmentDetail(r.segments[0].detail) !== r.reason && (
                <p className="trow-sub" style={{ color: "var(--text)", fontFamily: "var(--mono)" }}>
                  触发明细：{cleanSegmentDetail(r.segments[0].detail)}
                </p>
              )}
              <p className="trow-sub">{formatHistoryTimeline(r, day)}</p>
              <p className="trow-sub">异常连接 {r.connectionCount} 条 · 观察 {r.observations} 次</p>
              <HistoryDetails record={r} day={day} />
              <div className="history-actions">
                {r.readAt === null && r.ignoredAt === null && <button className="btn-link" disabled={working} onClick={() => void act("read", r.id)}>标为已读</button>}
                {r.ignoredAt === null && r.targetId !== "__controller" && <button className="btn-link" disabled={working} onClick={() => void act("ignore", r.id)}>我主动切的（忽略）</button>}
                <button className="btn-link" onClick={() => void copy(r.id)}>复制脱敏复盘</button>
                <button className="btn-link btn-link-danger" data-destructive="true" disabled={working} onClick={() => setConfirm({ id: r.id })}>删除</button>
              </div>
              {manualCopy?.id === r.id && <textarea aria-label="脱敏复盘" readOnly value={manualCopy.text} onFocus={e => e.target.select()} />}
              {confirm?.id === r.id && deletion(r.id)}
            </article>
          ))}
        </section>
      ))}
      {matches > limit && <button className="btn" onClick={() => setLimit(n => n + 30)}>显示更多记录</button>}
    </div>
  );
});

export default function App() {
  const [snap, setSnap] = useState<AppSnapshot | null>(null);
  const lastRevRef = useRef<number>(0);
  const manualScanProbeIdRef = useRef<number | null>(null);
  const userPickedTargetRef = useRef<boolean>(false);

  const [activeTab, setActiveTab] = useState<ActiveTab>("home");
  const [historyEntry, setHistoryEntry] = useState(0);
  // Drill-down subpage inside "监控" tab for Detection Results (4-Tab native navigation)
  const [showResultsDetail, setShowResultsDetail] = useState<boolean>(false);
  const [selectedTargetId, setSelectedTargetId] = useState<string | null>(null);
  const [focusDial, setFocusDial] = useState<boolean>(false);
  const [ddOpen, setDdOpen] = useState(false);
  const [updatePopoverOpen, setUpdatePopoverOpen] = useState(false);
  const [modal, setModal] = useState<ModalKind>(null);
  const modalRef = useRef<HTMLDivElement>(null);
  const serviceCardRef = useRef<HTMLElement>(null);
  const [focusServiceCard, setFocusServiceCard] = useState(false);
  const serviceBusyRef = useRef(false);
  const [toastMsg, setToastMsg] = useState<string | null>(null);

  // Pure-IP Risk Profiler state with in-flight + sequence guard (Codex P2-04 & NEW-P1-09)
  const [ipQuery, setIpQuery] = useState("");
  const [ipLoading, setIpLoading] = useState(false);
  const [ipReport, setIpReport] = useState<IpRiskReport | null>(null);
  const ipReqSeqRef = useRef<number>(0);
  const diagReqSeqRef = useRef<number>(0);

  // Custom target form state
  const [addingCustom, setAddingCustom] = useState(false);
  const [customName, setCustomName] = useState("");
  const [customDomain, setCustomDomain] = useState("");
  const [customPolicy, setCustomPolicy] = useState<TargetPolicy>("route_only");

  // Local draft for companyDns (Codex P2-03)
  const [dnsDraft, setDnsDraft] = useState("");

  const showToast = useCallback((msg: string) => {
    setToastMsg(msg);
    window.setTimeout(() => {
      setToastMsg((prev) => (prev === msg ? null : prev));
    }, 2800);
  }, []);

  const acceptSnapshot = useCallback((next: AppSnapshot) => {
    if (next.snapshotRevision >= lastRevRef.current) {
      lastRevRef.current = next.snapshotRevision;
      setSnap(next);
    }
  }, []);

  const [firewallInfo, setFirewallInfo] = useState<FirewallInfo & { uninstallIssue?: string | null }>();
  const [updateSnap, setUpdateSnap] = useState<UpdateSnapshot | null>(null);
  // The Rust gate also knows whether WFP could be queried. Both entry points
  // stay disabled until it returns an answer for this protection state.
  const gateKey = updateSnap?.phase === "downloaded" && snap ? JSON.stringify([
    snap.os, snap.session?.level, snap.firewallArmingSupported, snap.firewallState,
    snap.firewallSeverity, snap.firewallLabel, snap.staleRecords, snap.serviceMode.state,
  ]) : null;
  const [installGate, setInstallGate] = useState<{ key: string; reason: string | null } | null>(null);
  useEffect(() => {
    if (!gateKey) {
      setInstallGate(null);
      return;
    }
    let disposed = false;
    const read = () => {
      void invoke<string | null>("update_block_reason").then(reason => {
        if (!disposed) setInstallGate({ key: gateKey, reason });
      }).catch(() => {
        if (!disposed) setInstallGate({ key: gateKey, reason: "无法核验安装条件，请重新打开窗口再试。" });
      });
    };
    read();
    window.addEventListener("focus", read);
    return () => {
      disposed = true;
      window.removeEventListener("focus", read);
    };
  }, [gateKey]);
  const [busy, setBusy] = useState("");
  const [results, setResults] = useState<Record<string, DrillResult>>({});
  const [diagnosis, setDiagnosis] = useState<ConnectivityDiagnosis | null>(null);
  const [diagnosing, setDiagnosing] = useState(false);
  const [diagOpen, setDiagOpen] = useState(false);
  useEffect(() => {
    void invoke<FirewallInfo>("get_firewall_info").then(setFirewallInfo).catch(() => showToast("无法读取离线急救命令"));
    void invoke<UpdateSnapshot>("get_update_status").then(setUpdateSnap).catch(() => {});
  }, [showToast]);
  useEffect(() => {
    if (snap?.firewallState === "recovery_failed") setModal({ type: "offline_rescue" });
  }, [snap?.firewallState]);

  useEffect(() => {
    // A restored window or newly opened dialog must never focus a destructive action.
    if (modal) modalRef.current?.focus();
  }, [modal]);
  useEffect(() => {
    const clearDestructiveFocus = () => {
      const active = document.activeElement;
      if (active instanceof HTMLElement && (active.dataset.destructive || active.classList.contains("btn-danger"))) active.blur();
    };
    const onRestore = () => {
      clearDestructiveFocus();
      window.requestAnimationFrame(clearDestructiveFocus);
    };
    window.addEventListener("focus", onRestore);
    document.addEventListener("visibilitychange", onRestore);
    return () => {
      window.removeEventListener("focus", onRestore);
      document.removeEventListener("visibilitychange", onRestore);
    };
  }, []);

  const runFirewall = async (cmd: string) => {
    if (busy) return;
    setBusy(cmd);
    setModal(null);
    try {
      if (["arm_firewall_preview", "rebind_firewall", "emergency_hard_block"].includes(cmd)) {
        acceptSnapshot(await invoke<AppSnapshot>(cmd));
        setResults({});
        showToast(cmd === "rebind_firewall"
          ? "防火墙已重新绑定，请重新检测出口"
          : cmd === "emergency_hard_block"
            ? "已执行紧急断流，需要手动解除"
            : "防裸连已武装，演练结束后请撤防");
      } else {
        const result = await invoke<DrillResult>(cmd);
        if (cmd === "emergency_clear_firewall") {
          setResults({});
          showToast(result.message);
        } else setResults(prev => ({ ...prev, [cmd]: result }));
      }
    } catch (e) {
      if (cmd.startsWith("run_drill")) {
        setResults(prev => ({ ...prev, [cmd]: { status: "failed", message: String(e), details: [] } }));
      } else showToast(String(e));
      if (cmd.includes("clear") || cmd.includes("disarm")) setModal({ type: "offline_rescue" });
    } finally {
      setBusy("");
    }
  };

  useEffect(() => {
    let disposed = false;
    const consumeClick = async () => {
      if (disposed || !(await invoke<boolean>("consume_history_click")) || disposed) return;
      setUpdatePopoverOpen(false);
      setShowResultsDetail(false);
      setModal(current => current?.type === "offline_rescue" ? current : null);
      setActiveTab("history");
      // A notification may refer to a different target than the current filter.
      setHistoryEntry(n => n + 1);
    };
    const listener = listen("vanelock://open-history", () => {
      void consumeClick().catch(() => showToast("请从底栏打开记录"));
    });
    void listener.then(consumeClick).catch(() => {
      if (!disposed) showToast("无法监听通知点击，请从底栏打开记录");
    });
    return () => {
      disposed = true;
      void listener.then(unlisten => unlisten(), () => {});
    };
  }, [showToast]);

  // Register listener BEFORE initial get_snapshot + run_scan (Codex P1-16)
  useEffect(() => {
    let disposed = false;
    let unlistenFn: (() => void) | undefined;
    let unlistenUpdateFn: (() => void) | undefined;
    let unlistenOpenUpdatesFn: (() => void) | undefined;

    (async () => {
      try {
        const un = await listen<AppSnapshot>("vanelock://state", (ev) => {
          if (!disposed) acceptSnapshot(ev.payload);
        });
        const unUpd = await listen<UpdateSnapshot>("vanelock://update", (ev) => {
          if (!disposed) setUpdateSnap(ev.payload);
        });
        const unOpenUpd = await listen("vanelock://open-updates", () => {
          if (!disposed) {
            setActiveTab("settings");
            setShowResultsDetail(false);
          }
        });
        if (disposed) {
          un();
          unUpd();
          unOpenUpd();
          return;
        }
        unlistenFn = un;
        unlistenUpdateFn = unUpd;
        unlistenOpenUpdatesFn = unOpenUpd;

        const initial = await invoke<AppSnapshot>("get_snapshot");
        if (!disposed) {
          acceptSnapshot(initial);
          setDnsDraft(initial.firewallPrefs.companyDns);
        }
        if (disposed || (!initial.firewallArmingSupported && initial.session)) return;
        const scanned = await invoke<AppSnapshot>("run_scan");
        if (!disposed) acceptSnapshot(scanned);
      } catch (e) {
        if (!disposed) showToast(`初始化失败: ${String(e)}`);
      }
    })();

    return () => {
      disposed = true;
      if (unlistenFn) unlistenFn();
      if (unlistenUpdateFn) unlistenUpdateFn();
      if (unlistenOpenUpdatesFn) unlistenOpenUpdatesFn();
    };
  }, [acceptSnapshot, showToast]);

  const handleCheckUpdates = async () => {
    try {
      const next = await invoke<UpdateSnapshot>("check_for_updates");
      setUpdateSnap(next);
      if (next.phase === "up_to_date") showToast(next.message ?? "当前已是最新版本");
      else if (next.phase === "available" && next.release) showToast(`发现新版本 v${next.release.version}`);
      else if (next.phase === "downloaded" && next.release) showToast(`v${next.release.version} 安装包已就绪`);
      else if (next.phase === "error" && next.message) showToast(next.message);
    } catch (e) {
      showToast(`检查更新失败：${String(e)}`);
    }
  };

  const handleDownloadUpdate = async () => {
    try {
      const next = await invoke<UpdateSnapshot>("download_update");
      setUpdateSnap(next);
      if (next.phase === "downloaded" && next.release) {
        showToast(`v${next.release.version} 下载并校验完成`);
      }
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleInstallUpdate = async () => {
    try {
      const next = await invoke<UpdateSnapshot>("install_update");
      setUpdateSnap(next);
      if (next.message) showToast(next.message);
    } catch (e) {
      showToast(String(e));
    }
  };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (modal) {
          if (!busy) setModal(null);
        } else if (updatePopoverOpen) setUpdatePopoverOpen(false);
        else if (ddOpen) setDdOpen(false);
        else if (activeTab === "home" && showResultsDetail) {
          setShowResultsDetail(false);
          setFocusDial(false);
        } else if (activeTab === "drills" && snap && !snap.firewallArmingSupported) {
          setActiveTab("home");
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [modal, busy, updatePopoverOpen, ddOpen, activeTab, showResultsDetail, snap?.firewallArmingSupported]);

  useEffect(() => {
    if (activeTab !== "settings" || !focusServiceCard) return;
    serviceCardRef.current?.scrollIntoView({ block: "center" });
    serviceCardRef.current?.focus({ preventScroll: true });
    setFocusServiceCard(false);
  }, [activeTab, focusServiceCard]);

  const isLocked = Boolean(snap?.session);
  const isScanning = snap?.probeState === "scanning";
  const foregroundScanning = isForegroundScan(snap);
  const report = snap?.lastReport ?? null;

  const activeTargets = useMemo(() => {
    if (!snap) return [];
    if (snap.session) {
      const idSet = new Set(snap.session.targetIds);
      return snap.targets.filter((t) => idSet.has(t.id));
    }
    return snap.targets.filter((t) => t.enabled);
  }, [snap]);

  useEffect(() => {
    if (activeTargets.length === 0) {
      setSelectedTargetId(null);
      setFocusDial(false);
    } else if (!selectedTargetId || !activeTargets.some((t) => t.id === selectedTargetId)) {
      setSelectedTargetId(activeTargets[0].id);
      setFocusDial(false);
    }
  }, [activeTargets, selectedTargetId]);

  // Only auto-select the first issue target on initial load when user hasn't picked a target
  // and is NOT actively reading the drill-down results view (Codex R3-P1-02!)
  useEffect(() => {
    if (!report || !report.clashUp || showResultsDetail || userPickedTargetRef.current) return;
    const firstIssue = activeTargets.find((t) =>
      (report.perTargetChecks[t.id] ?? []).some((c) => c.status === "fail" || c.status === "warn")
    );
    if (firstIssue) setSelectedTargetId(firstIssue.id);
  }, [report?.scannedAt, showResultsDetail]);

  // Toast completion ONLY when the exact manually-triggered probeId completes (Codex R4-P1-02!)
  useEffect(() => {
    if (!snap) return;
    const expected = manualScanProbeIdRef.current;
    if (expected === null) return;
    if (snap.probeState === "completed" && snap.lastReport?.epoch.probeId === expected) {
      manualScanProbeIdRef.current = null;
      const issues = snap.lastReport.totalIssues ?? 0;
      showToast(
        issues === 0 && snap.canLock
          ? snap.firewallArmingSupported ? "体检完成，可点右上角锁定" : "体检完成，可点右上角开始监测"
          : issues > 0
            ? `体检完成：检出 ${issues} 项异常，可点「查看检测明细」定位`
            : "体检完成，请查看下方提示"
      );
    } else if (
      snap.probeState === "cancelled" ||
      (snap.probeState === "scanning" && snap.activeProbeId !== null && snap.activeProbeId !== expected) ||
      (snap.probeState === "completed" && snap.lastReport?.epoch.probeId !== expected)
    ) {
      manualScanProbeIdRef.current = null;
    }
  }, [snap?.probeState, snap?.activeProbeId, snap?.lastReport?.epoch.probeId, snap?.canLock, showToast]);

  useEffect(() => {
    if (snap) setDnsDraft(snap.firewallPrefs.companyDns);
  }, [snap?.firewallPrefs.companyDns]);

  useEffect(() => {
    if (snap?.sessionState === "locked_green") {
      diagReqSeqRef.current += 1;
      setDiagnosing(false);
      setDiagnosis(null);
      setDiagOpen(false);
    }
  }, [snap?.sessionState]);

  useEffect(() => {
    diagReqSeqRef.current += 1;
    setDiagnosing(false);
    setDiagnosis(null);
    setDiagOpen(false);
  }, [
    snap?.firewallState,
    snap?.serviceMode.state,
    snap?.rebindRequired,
    snap?.networkGeneration,
    snap?.staleRecords,
  ]);

  if (!snap) {
    return (
      <div className="app-frame" style={{ justifyContent: "center", alignItems: "center" }}>
        <div style={{ fontSize: 14, fontWeight: 650 }}>正在启动 VaneLock…</div>
        <div className="trow-sub" style={{ marginTop: 6 }}>正在只读读取本地 Clash / Mihomo 状态</div>
      </div>
    );
  }

  const watchOnly = !snap.firewallArmingSupported;
  const openUnlockModal = async () => {
    if (watchOnly) {
      setModal({ type: "unlock" });
      return;
    }
    if (busy) return;
    setBusy("prepare_unlock");
    try {
      const refreshed = await invoke<AppSnapshot>("refresh_running_processes");
      acceptSnapshot(refreshed);
      setModal({ type: "unlock" });
    } catch (e) {
      setModal({ type: "unlock", refreshError: String(e) });
    } finally {
      setBusy("");
    }
  };

  const handleDiagnoseConnectivity = async () => {
    if (diagnosing) return;
    const seq = ++diagReqSeqRef.current;
    setDiagnosing(true);
    setDiagOpen(true);
    try {
      const res = await invoke<ConnectivityDiagnosis>("diagnose_connectivity");
      if (seq !== diagReqSeqRef.current) return;
      setDiagnosis(res);
    } catch (e) {
      if (seq !== diagReqSeqRef.current) return;
      showToast(`断网排查失败：${String(e)}`);
    } finally {
      if (seq === diagReqSeqRef.current) {
        setDiagnosing(false);
      }
    }
  };

  const handleScan = async () => {
    if (isScanning) return;
    try {
      const updated = await invoke<AppSnapshot>("run_scan");
      acceptSnapshot(updated);
      if (updated.probeState === "scanning" && updated.activeProbeId !== null) {
        manualScanProbeIdRef.current = updated.activeProbeId;
        showToast("已开始体检，请稍候…");
      }
    } catch (e) {
      manualScanProbeIdRef.current = null;
      showToast(`检测失败: ${String(e)}`);
    }
  };

  const startedSession = (updated: AppSnapshot, warnings: boolean) => {
    acceptSnapshot(updated);
    if (!updated.firewallArmingSupported) {
      showToast(updated.session
        ? warnings ? "已带提醒开始监测，仅记录不断网" : "已开始持续监测，仅记录不断网"
        : updated.watchMessage ?? "正在复核当前出口，请稍候");
    } else if (updated.lockLevel === "hardcore") {
      showToast(warnings ? "已带告警锁定，系统防裸连已武装" : "已硬核锁定，系统防裸连已武装");
    } else {
      showToast(warnings ? "已带告警锁定，实时监控并自动掐断异常连接" : "已标准锁定，实时监控并自动掐断异常连接");
    }
  };

  const handleLockClick = async () => {
    setDdOpen(false);
    if (busy) return;
    if (isScanning && !(watchOnly && isLocked)) {
      showToast("正在检测中，请等待检测完成后再操作");
      return;
    }
    if (isLocked) {
      await openUnlockModal();
      return;
    }
    const expectedProbeId = report?.epoch.probeId ?? null;
    setBusy("lock_session");
    try {
      const updated = await invoke<AppSnapshot>("lock_session", {
        allowWarnings: false,
        expectedProbeId,
      });
      startedSession(updated, false);
    } catch (e) {
      const msg = String(e);
      if (msg.includes("NEEDS_WARN_CONFIRM:")) {
        const parts = msg.split("NEEDS_WARN_CONFIRM:")[1]?.split(":") ?? [];
        const count = Number(parts[0]) || 1;
        const probeId = Number(parts[1]) || expectedProbeId || 0;
        setModal({ type: "force_lock", warnCount: count, probeId });
      } else {
        showToast(msg);
      }
    } finally {
      setBusy("");
    }
  };

  const handleConfirmForceLock = async () => {
    if (modal?.type !== "force_lock" || busy) return;
    setBusy("force_lock");
    try {
      const updated = await invoke<AppSnapshot>("lock_session", {
        allowWarnings: true,
        expectedProbeId: modal.probeId,
      });
      startedSession(updated, true);
      setModal(null);
    } catch (e) {
      setModal(null);
      showToast(String(e));
    } finally {
      setBusy("");
    }
  };

  const handleConfirmUnlock = async () => {
    if (busy) return;
    setBusy("unlock_session");
    try {
      const updated = await invoke<AppSnapshot>("unlock_session");
      acceptSnapshot(updated);
      setModal(null);
      showToast(watchOnly ? "已停止监测，历史记录仍保留" : "已解锁监控会话，设置页已恢复可编辑");
    } catch (e) {
      showToast(String(e));
    } finally {
      setBusy("");
    }
  };

  const handleConfirmManualRecover = async () => {
    if (modal?.type !== "manual_recover" || busy) return;
    setBusy("manual_recover");
    try {
      const updated = await invoke<AppSnapshot>("confirm_manual_recover", {
        expectedProbeId: modal.probeId,
        expectedIncidentRevision: modal.incidentRevision,
      });
      acceptSnapshot(updated);
      setModal(null);
      showToast("已收起历史提醒，继续绿灯监控");
    } catch (e) {
      showToast(String(e));
    } finally {
      setBusy("");
    }
  };

  const handlePickLevel = async (level: LockLevel) => {
    setDdOpen(false);
    try {
      const updated = await invoke<AppSnapshot>("set_lock_level", { level });
      acceptSnapshot(updated);
      showToast(level === "hardcore" ? "已选：硬核锁定" : "已选：标准锁定");
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleToggleTarget = async (id: string) => {
    try {
      const updated = await invoke<AppSnapshot>("toggle_target", { targetId: id });
      acceptSnapshot(updated);
      setFocusDial(false);
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleSetTargetPolicy = async (id: string, policy: TargetPolicy) => {
    try {
      const updated = await invoke<AppSnapshot>("set_target_policy", { targetId: id, policy });
      acceptSnapshot(updated);
      showToast("检测标准已更新，将按新标准复查");
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleToggleBrowser = async (browserId: string) => {
    try {
      const updated = await invoke<AppSnapshot>("toggle_guarded_browser", { browserId });
      acceptSnapshot(updated);
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleAddCustom = async () => {
    try {
      const updated = await invoke<AppSnapshot>("add_custom_target", {
        name: customName,
        domain: customDomain,
        policy: customPolicy,
      });
      acceptSnapshot(updated);
      setCustomName("");
      setCustomDomain("");
      setAddingCustom(false);
      showToast("已添加目标，请回到「监控」点击圆盘重检");
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleRemoveCustom = async (id: string) => {
    try {
      const updated = await invoke<AppSnapshot>("remove_custom_target", { targetId: id });
      acceptSnapshot(updated);
      if (selectedTargetId === id) {
        setSelectedTargetId(null);
        setFocusDial(false);
      }
      showToast("已删除自定义目标，报告已标为待重检");
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleUpdatePrefs = async (next: { allowLan?: boolean; rebootPolicy?: RebootPolicy; companyDns?: string }) => {
    try {
      const updated = await invoke<AppSnapshot>("update_firewall_prefs", {
        prefs: { ...snap.firewallPrefs, ...next },
      });
      acceptSnapshot(updated);
      if (next.companyDns !== undefined) showToast("公司内网 DNS 已保存");
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleManageService = async (install: boolean) => {
    if (busy || serviceBusyRef.current || isLocked) return;
    if (!install && !["disabled", "read_only_preview"].includes(snap.firewallState)) {
      showToast("请先关闭防裸连并清除残留规则，再卸载服务模式");
      return;
    }
    serviceBusyRef.current = true;
    setBusy(install ? "install_service" : "uninstall_service");
    setModal(null);
    try {
      const updated = await invoke<AppSnapshot>("manage_service", { install });
      acceptSnapshot(updated);
      showToast(install
        ? updated.serviceMode.state === "running" ? "服务模式已就绪" : updated.serviceMode.detail ?? "服务模式尚未就绪，请查看状态"
        : watchOnly ? "已卸载旧版后台服务" : "已卸载服务模式，恢复按需授权（默认）");
    } catch (e) {
      showToast(`服务模式操作失败：${String(e)}`);
    } finally {
      serviceBusyRef.current = false;
      setBusy("");
    }
  };

  const handleInspectIp = async () => {
    const q = ipQuery.trim();
    if (!q || ipLoading) return;
    const seq = ++ipReqSeqRef.current;
    setIpLoading(true);
    try {
      const r = await invoke<IpRiskReport>("inspect_pure_ip", { ip: q });
      if (seq === ipReqSeqRef.current) setIpReport(r);
    } catch (e) {
      if (seq === ipReqSeqRef.current) showToast(String(e));
    } finally {
      if (seq === ipReqSeqRef.current) setIpLoading(false);
    }
  };

  const effectiveLevel = snap.session?.level ?? snap.lockLevel;
  const lvlShort = effectiveLevel === "hardcore" ? "硬核" : "标准";
  const clashUp = report?.clashUp ?? false;
  const totalIssues = report?.totalIssues ?? 0;
  const canRefreshOnStart = watchOnly && !isLocked && snap.reportStale && !snap.staleRecords
    && (snap.firewallState === "disabled" || snap.firewallState === "read_only_preview");
  const canLock = snap.canLock || canRefreshOnStart;
  const routeOnlyTargets = activeTargets.filter((t) => isRouteOnlyTarget(t));
  const ipDegradedToNode = activeTargets.some(
    (t) => !isRouteOnlyTarget(t) && (snap.session
      ? snap.session.baselines[t.id]?.evidence === "b"
      : report?.observations[t.id]?.evidence === "b")
  );
  const routeUnconfirmed = snap.pureIpRouteUnconfirmed;
  const directHit = report?.sharedChecks.some((c) => c.number === 5 && c.blocking)
    || activeTargets.some((t) => report?.observations[t.id]?.directDetected);

  // Topbar status driven strictly by lock/session state (Codex NEW-P1-01)
  let leftStatusLamp: LampTone = "gray";
  let leftStatusTxt = watchOnly ? "未监测" : "未锁定";
  let lockBtnIcon: IconName = "lock";
  let lockBtnTxt = "锁定";
  let lockComboCls = canLock ? "style-lock has-dd" : "style-disabled has-dd";

  if (isLocked) {
    lockBtnIcon = "unlock";
    lockBtnTxt = "解锁";
    switch (snap.sessionState) {
      case "tripped_prerequisite":
        leftStatusLamp = "red";
        leftStatusTxt = "前提失效";
        lockComboCls = "style-tripped";
        break;
      case "tripped_drift":
        leftStatusLamp = "red";
        leftStatusTxt = "漂移告警";
        lockComboCls = "style-tripped";
        break;
      case "tripped_down":
        leftStatusLamp = "red";
        leftStatusTxt = "Clash 离线";
        lockComboCls = "style-tripped";
        break;
      case "evidence_insufficient":
        leftStatusLamp = "amber";
        leftStatusTxt = "待复核";
        lockComboCls = "style-amber";
        break;
      case "awaiting_manual_recover":
        leftStatusLamp = "amber";
        leftStatusTxt = "曾有偏离";
        lockComboCls = "style-amber";
        break;
      case "locked_with_warnings":
        leftStatusLamp = "amber";
        leftStatusTxt = "带告警监控";
        lockComboCls = "style-amber";
        break;
      default:
        leftStatusLamp = "green";
        leftStatusTxt = `${lvlShort}监控中`;
        lockComboCls = "style-unlock";
        break;
    }
  }

  let centerMain = "待检测";
  let centerSub = "点击圆盘开始体检";
  if (report && !clashUp) {
    centerMain = report.controllerError ? "接口异常" : "Clash 离线";
    centerSub = report.controllerError ? "本地控制接口读取失败" : "请先启动 Clash Verge（虚拟网卡）";
  } else if (report && activeTargets.length === 0) {
    centerMain = effectiveLevel === "hardcore" && snap.firewallArmingSupported ? "纯防裸连监控" : "全机 TUN 监控";
    centerSub = report.tunVerified ? `TUN ${report.tunDevice ?? "-"} 已接管` : "TUN 接管未确认";
  } else if (report && activeTargets.length > 0) {
    const focused = focusDial && selectedTargetId ? activeTargets.find((t) => t.id === selectedTargetId) : null;
    if (activeTargets.length > 1 && !focused) {
      const ipMeasured = activeTargets.filter((t) => report.observations[t.id]?.evidence === "a").length;
      const routeConfirmed = activeTargets.filter((t) => {
        const obs = report.observations[t.id];
        if (!isRouteOnlyTarget(t)) return false;
        if (obs?.evidence === "b") return true;
        return (
          isLocked &&
          (snap.sessionState === "locked_green" || snap.sessionState === "locked_with_warnings") &&
          obs?.evidence === "c" &&
          !!snap.session?.baselines[t.id]
        );
      }).length;
      const chains = new Set(activeTargets.flatMap(({ id }) => {
        const obs = report.observations[id];
        return obs && ["a", "b"].includes(obs.evidence) && !obs.directDetected
          ? [JSON.stringify(obs.proxyChain)] : [];
      }));
      centerMain = chains.size > 1 ? `${chains.size} 条代理链` : `${activeTargets.length} 个守卫目标`;
      centerSub = routeConfirmed > 0
        ? `${ipMeasured} 个测得 IP · ${routeConfirmed} 个路由已确认`
        : `${ipMeasured} 个目标已实测出口 · 点击目标查看`;
    } else {
      const target = focused ?? activeTargets[0];
      const obs = report.observations[target.id];
      centerMain = exitChipLabel(obs);
      centerSub = target.shortName;
      if (obs?.directDetected) {
        centerSub += watchOnly ? " · 无法开始监测" : " · 禁止锁定";
      } else if (obs?.evidence === "a" && obs.maskedIp) {
        centerMain = obs.maskedIp;
        centerSub += ` · ${obs.ispSummary}`;
      } else if (obs?.evidence === "b") {
        centerMain = obs.proxyChain[0] ?? "路由已确认";
        centerSub += isRouteOnlyTarget(target)
          ? " · 纯路由守卫（不测 IP）"
          : " · 节点已确认（IP 暂未回显）";
      }
    }
  }

  const C = 2 * Math.PI * 114; // r = 114 inside 264x264 SVG
  let dialCls = "";
  let arcStroke = "#b4b0b5";
  let dashOffset = C * 0.72;
  let pillCls = "sp-gray";
  let pillIcon: IconName | null = null;
  let pillTxt = "待检测";
  let guideCls = "gc-neutral";
  let guideText = snap.phaseNotice;

  if (snap.sessionState === "tripped_prerequisite") {
    dialCls = "dial-tripped";
    arcStroke = "#d1342c";
    dashOffset = 0;
    pillCls = "sp-red";
    pillIcon = "alertOctagon";
    pillTxt = directHit ? "直连告警" : "底层接管失效";
    centerMain = directHit ? "检测到直连" : "接管条件失效";
    centerSub = "请查看检测明细";
    guideCls = "gc-red";
    guideText = directHit
      ? "发现直连风险，已停止外部探测。请查看明细确认受影响的目标并修正规则。"
      : "检测到系统代理或 TUN 接管条件失效（已停止自动外网探测以防本工具自身直连）。";
  } else if (snap.sessionState === "tripped_drift") {
    dialCls = "dial-tripped";
    arcStroke = "#d1342c";
    dashOffset = 0;
    pillCls = "sp-red";
    pillIcon = "alertOctagon";
    pillTxt = `${new Set(snap.drifted.map((d) => d.targetId)).size} 个目标出口偏离`;
    if (snap.drifted[0]) {
      centerMain = snap.drifted[0].actualDisplay;
      centerSub = `${snap.drifted[0].targetName} 偏离基线 ${snap.drifted[0].expectedDisplay}`;
    }
    guideCls = "gc-red";
    guideText = `检测到 ${snap.drifted.length} 条出口偏离记录。请暂停受影响的请求，并核对下方记录。`;
  } else if (snap.sessionState === "tripped_down") {
    dialCls = "dial-tripped";
    arcStroke = "#d1342c";
    dashOffset = 0;
    pillCls = "sp-red";
    pillIcon = "alertOctagon";
    pillTxt = "Clash 离线";
    centerMain = "Clash 离线";
    guideCls = "gc-red";
    guideText = "检测到 Clash 已退出或失联，请检查 Clash。";
  } else if (snap.networkState === "reconnecting" || snap.confirmingTargets.length > 0) {
    dialCls = "dial-locked-warn";
    arcStroke = "#d99007";
    dashOffset = C * 0.15;
    pillCls = "sp-amber";
    pillIcon = "refresh";
    pillTxt = snap.confirmingTargets.length > 0 ? "出口变化复核中" : "网络恢复观察中";
    guideCls = "gc-amber";
    guideText = snap.confirmingTargets.length > 0
      ? "正在独立复测出口变化，复核期间不会因此关闭业务连接。"
      : "正在等待 Clash 和 TUN 稳定，随后会自动复核。";
  } else if (snap.sessionState === "evidence_insufficient") {
    dialCls = "dial-locked-warn";
    arcStroke = "#d99007";
    dashOffset = C * 0.15;
    pillCls = "sp-amber";
    pillIcon = "alertTriangle";
    pillTxt = "出口证据待复核";
    guideCls = "gc-amber";
    guideText =
      snap.degradedTargets.length > 0
        ? `${snap.degradedTargets.join("、")}。可点圆盘重测，或等下轮自动复核。`
        : "当前出口证据待复核。请点击圆盘重新检测，防火墙状态以页面提示为准。";
  } else if (!watchOnly && snap.sessionState === "awaiting_manual_recover") {
    dialCls = "dial-locked-warn";
    arcStroke = "#d99007";
    dashOffset = 0;
    pillCls = "sp-amber";
    pillIcon = "alertTriangle";
    pillTxt = "曾有出口偏离 · 待确认";
    guideCls = "gc-amber";
    guideText = "保护仍在运行且当前出口已回到基线；核对下方异常记录后，点「已知晓，恢复绿灯」即可收起提醒（不会解锁或重装防火墙）。";
  } else if (foregroundScanning) {
    dialCls = "dial-scanning";
    arcStroke = "#e55b0c";
    dashOffset = C * 0.35;
    pillCls = "sp-scan";
    pillTxt = isLocked ? "监控复检中…" : "正在检测…";
    guideText = "正在验证本地 TUN 接管状态、读取 Mihomo /connections 路由证据与风险画像…";
  } else if (snap.sessionState === "locked_green") {
    dialCls = "dial-locked";
    arcStroke = "#15955f";
    dashOffset = 0;
    pillCls = "sp-green";
    pillIcon = "check";
    pillTxt = watchOnly ? "持续监测中" : activeTargets.length === 0 ? "监控基线已锁" : "基线匹配 · 监控中";
    guideCls = "gc-green";
    guideText = watchOnly
      ? "正在按原基准监测出口变化，仅记录提醒，不会断开连接。"
      : ipDegradedToNode
      ? "部分目标暂未回显 IP，锁定期间仅监控其代理链变化。"
      : `正在监控出口与路由变化（${lvlShort}策略，${activeTargets.length} 个守卫目标已冻结，定期自动复核）。`;
  } else if (snap.sessionState === "locked_with_warnings") {
    dialCls = "dial-locked-warn";
    arcStroke = "#d99007";
    dashOffset = 0;
    pillCls = "sp-amber";
    pillIcon = "alertTriangle";
    pillTxt = "带告警监控中";
    guideCls = "gc-amber";
    const warnSummaries: string[] = [];
    if (report) {
      for (const c of report.sharedChecks) {
        if (c.status === "warn" || c.status === "fail") {
          warnSummaries.push(`底座 · ${c.title}（${c.badge}）`);
        }
      }
      for (const t of activeTargets) {
        for (const c of report.perTargetChecks[t.id] ?? []) {
          if (c.status === "warn" || c.status === "fail") {
            warnSummaries.push(`${t.shortName} · ${c.title}（${c.badge}）`);
          }
        }
      }
    }
    guideText = watchOnly
      ? "监测仍在运行，请查看检测明细。" + warnSummaries.slice(0, 2).join("；")
      : warnSummaries.length > 0
      ? `出口未偏移，保护仍在生效，但有 ${warnSummaries.length} 项提醒：${warnSummaries.slice(0, 2).join("；")}${warnSummaries.length > 2 ? " 等" : ""}。不影响继续使用，点下方「查看检测明细」看一眼即可，无需立刻解锁。`
      : "出口未偏移，保护仍在生效，但存在辅助检查提醒。不影响继续使用，点下方「查看检测明细」查看，无需立刻解锁。";
  } else if (snap.reportStale) {
    dialCls = "dial-warn";
    arcStroke = "#d99007";
    dashOffset = C * 0.3;
    pillCls = "sp-amber";
    pillIcon = "refresh";
    pillTxt = watchOnly ? "需重新检测" : "配置已变更 · 请重检";
    guideCls = "gc-amber";
    guideText = watchOnly ? "旧报告已作废，开始监测时将重新核验当前出口。" : "你刚刚调整了守卫目标或网络已变化，旧报告已作废。请点击圆盘重新检测后再锁定。";
  } else if (snap.reportExpired) {
    dialCls = "dial-warn";
    arcStroke = "#d99007";
    dashOffset = C * 0.3;
    pillCls = "sp-amber";
    pillIcon = "clock";
    pillTxt = "报告已过期 · 请重检";
    guideCls = "gc-amber";
    guideText = snap.lockBlockReason ?? "检测报告已超过 5 分钟有效期，请点击圆盘重新检测。";
  } else if (report) {
    const cleanAndLockable = totalIssues === 0 && canLock && !directHit;
    const blocked = !clashUp || directHit;
    dialCls = cleanAndLockable ? "dial-ready" : "dial-warn";
    arcStroke = cleanAndLockable ? "#15955f" : blocked ? "#d1342c" : "#d99007";
    dashOffset = cleanAndLockable ? 0 : C * 0.22;
    pillCls = cleanAndLockable ? "sp-green" : blocked ? "sp-red" : "sp-amber";
    pillIcon = cleanAndLockable ? "check" : blocked ? "alertOctagon" : "alertTriangle";
    guideCls = cleanAndLockable ? "gc-green" : blocked ? "gc-red" : "gc-amber";
    if (directHit) {
      pillTxt = "直连告警";
      guideText = "发现直连风险，已停止外部探测。请查看检测明细。";
    } else if (cleanAndLockable) {
      pillTxt = ipDegradedToNode ? "可监测代理链" : "全部体检通过";
      guideText = watchOnly
        ? "点右上角「开始监测」，以当前出口为基准。出现偏离时仅记录提醒，不会断开连接。"
        : ipDegradedToNode
        ? "部分目标暂未回显 IP，锁定后将按代理链监控。"
        : routeOnlyTargets.length > 0
          ? `体检通过！可点右上角「锁定」开启基线监控（${routeOnlyTargets.map((t) => t.shortName).join("、")} 按代理链守卫）。`
          : "体检通过！可点右上角「锁定」开启基线监控。";
    } else {
      const hasIdleTarget = activeTargets.some((t) => {
        const ev = report.observations[t.id]?.evidence;
        return !ev || ev === "c" || ev === "u";
      });
      pillTxt = !clashUp
        ? "Clash 不可用"
        : totalIssues > 0
          ? `检出 ${totalIssues} 项异常`
          : hasIdleTarget
            ? "暂无活跃流量"
            : "出口待复核";
      guideText = report.rootCause ?? (totalIssues > 0
        ? `检出 ${totalIssues} 项异常，点击下方「查看检测明细」定位具体问题。`
        : snap.lockBlockReason ?? "暂未抓到对应应用的活跃连接，发一次请求后再点圆盘重检即可。");
    }
  }

  if (routeUnconfirmed && !directHit && !foregroundScanning && !snap.reportStale && !snap.reportExpired && (snap.sessionState === "locked_with_warnings" || snap.sessionState === "unlocked")) {
    pillCls = "sp-amber";
    pillIcon = "alertTriangle";
    arcStroke = "#d99007";
    guideCls = "gc-amber";
    pillTxt = "纯 IP 路由待确认";
    guideText = report?.sharedChecks.find((c) => c.number === 5)?.detail ?? "暂未确认纯 IP 请求是否经过代理。";
  }

  if (routeUnconfirmed && !directHit && (snap.sessionState === "unlocked" || snap.sessionState === "locked_with_warnings")) {
    leftStatusLamp = "amber";
    leftStatusTxt = "路由待确认";
  }
  // An IP sample from a later report never upgrades the user-approved baseline.
  if (ipDegradedToNode && !directHit && !foregroundScanning && !snap.reportStale && !snap.reportExpired && (pillCls === "sp-green" || snap.sessionState === "locked_with_warnings" || (snap.sessionState === "unlocked" && canLock))) {
    dialCls = "dial-locked-warn";
    arcStroke = "#d99007";
    pillCls = "sp-amber";
    pillIcon = "alertTriangle";
    guideCls = "gc-amber";
    pillTxt = isLocked ? (watchOnly ? "仅监测节点" : "仅锁定节点 · 尚未锁定 IP") : "IP 未回显 · 需确认降级";
    if (!routeUnconfirmed) guideText = isLocked
      ? "后续测到的 IP 仅供参考。"
      : "未取得独立 IP 样本，确认后将仅按节点监测。";
    if (isLocked && activeTargets.length === 1 && report?.observations[activeTargets[0].id]?.evidence === "a") {
      centerSub = activeTargets[0].shortName + " · 本次实测，非基准";
    }
  }
  if (ipDegradedToNode && isLocked && (leftStatusLamp === "green" || snap.sessionState === "locked_with_warnings")) {
    leftStatusLamp = "amber";
    leftStatusTxt = watchOnly ? "仅监测节点" : "仅锁定节点";
  }
  if ((snap.reportStale || snap.reportExpired) && pillCls === "sp-green") {
    dialCls = "dial-locked-warn";
    arcStroke = "#d99007";
    pillCls = "sp-amber";
    pillIcon = "refresh";
    guideCls = "gc-amber";
    pillTxt = "旧报告 · 当前出口待复核";
    guideText = "以下出口证据已过期或网络条件已变化，不能代表当前出口正常。请重新检测。";
    if (leftStatusLamp === "green") {
      leftStatusLamp = "amber";
      leftStatusTxt = "出口待复核";
    }
  }

  const service = snap.serviceMode;
  const serviceRunning = service.state === "running";
  const serviceInstalled = service.state !== "not_installed";
  const uninstallIssue = serviceInstalled && snap.os === "windows" ? firewallInfo?.uninstallIssue : null;
  const serviceUnavailable = serviceInstalled && !serviceRunning;
  const rescueNotice = serviceUnavailable
    ? "旧版服务当前不可用。本次清理会单独请求管理员授权，成功后可在设置中卸载旧版服务。"
    : null;
  const serviceTone: LampTone = !snap.firewallArmingSupported
    ? serviceInstalled
      ? "amber"
      : "gray"
    : serviceRunning
      ? "green"
      : serviceInstalled
        ? "amber"
        : "gray";
  const serviceLabel = !snap.firewallArmingSupported
    ? serviceInstalled
      ? "旧版服务待卸载"
      : "仅监测不断网"
    : serviceRunning
      ? `服务模式运行中${service.serviceVersion ? ` · v${service.serviceVersion.replace(/^v/, "")}` : ""}`
      : service.state === "version_mismatch" ? "服务需更新"
      : service.state === "offline" ? "服务未运行" : "按需授权（默认）";
  const authorizationDetail = !snap.firewallArmingSupported
    ? serviceInstalled
      ? "当前仅监测不断网。检测到旧版后台服务，请先核验并清理残留规则，再卸载服务。"
      : "仅监测不断网，只记录和提醒，无需后台服务。"
    : serviceRunning
      ? "服务模式 · 每 15 秒实时核验内核"
      : serviceInstalled
        ? "服务当前不可用，尚未恢复持续内核核验，请更新或修复服务。"
        : snap.os === "windows"
          ? "按需授权：需以管理员身份启动 VaneLock 才能操作 WFP 防火墙。"
          : "按需授权：锁定与解锁时请求管理员授权；后台持续监测 TUN 网卡身份，不重复读取内核规则。";
  const serviceCardDetail = !snap.firewallArmingSupported
    ? serviceInstalled
      ? snap.os === "windows"
        ? "请用下方按钮清理、卸载旧版服务。如果清理失败，请在安装目录用管理员 PowerShell 运行 .\\VaneLock.exe --clear-firewall，再回来卸载。"
        : "当前仅监测不断网。检测到旧版后台服务，请先核验并清理残留规则，再卸载服务。"
      : null
    : service.detail;
  const openServiceSettings = () => {
    setShowResultsDetail(false);
    setActiveTab("settings");
    setFocusServiceCard(true);
  };
  const fwLabel = snap.firewallLabel;
  const fwTone: LampTone = { neutral: "gray", warning: "amber", danger: "red", success: "green" }[snap.firewallSeverity] as LampTone;
  const rescue = (
    <div className="drill-rescue">
      在{snap.os === "windows" ? " PowerShell " : "终端"}执行以下命令清除 VaneLock 保护。
      <pre className="prompt-pre">{firewallInfo?.commands.join("\n") || "暂时无法读取命令"}</pre>
      <button className="btn" disabled={!firewallInfo?.commands.length} onClick={() => {
        void navigator.clipboard.writeText(firewallInfo!.commands.join("\n")).then(() => showToast("急救命令已复制")).catch(() => showToast("请手动选择并复制命令"));
      }}>复制急救命令</button>
    </div>
  );
  const hasResidualFirewall = (watchOnly || !isLocked) && !["disabled", "read_only_preview"].includes(snap.firewallState);
  const hasLegacyFirewallArtifacts = serviceInstalled || hasResidualFirewall || !!snap.staleRecords;
  const showFirewallSettings = snap.firewallArmingSupported || hasLegacyFirewallArtifacts;
  const hardBlocked = ["hard_blocked", "residual_hard_blocked"].includes(snap.firewallState);
  if (hardBlocked || snap.rebindRequired || snap.firewallSeverity === "danger") {
    guideCls = "gc-red";
    guideText = snap.firewallDetail;
    dialCls = "dial-tripped";
    arcStroke = "#d1342c";
    pillCls = "sp-red";
    pillIcon = "alertOctagon";
    pillTxt = fwLabel;
    leftStatusLamp = "red";
    leftStatusTxt = watchOnly ? "旧规则告警" : isLocked ? "保护告警" : "未锁定";
    if (hardBlocked) {
      centerMain = snap.firewallState === "residual_hard_blocked" ? "可能仍在断流" : "已紧急断流";
      centerSub = "可手动清除规则恢复网络";
    } else if (snap.rebindRequired) {
      centerMain = "网卡绑定已变化";
      centerSub = "请重新绑定当前 TUN";
    } else if (isLocked && effectiveLevel === "hardcore") {
      centerMain = serviceUnavailable ? "服务核验中断" : "防裸连保护异常";
      centerSub = serviceUnavailable ? "可授权解锁后修复服务" : "请暂停联网并核验规则";
    }
  } else if (!watchOnly && snap.drifted.length > 0) {
    // A loss of firewall verification must not hide an independently confirmed target drift.
    guideCls = "gc-red";
    guideText += ` ${snap.firewallDetail}`;
    dialCls = "dial-tripped";
    arcStroke = "#d1342c";
    pillCls = "sp-red";
    pillIcon = "alertOctagon";
    pillTxt = `${new Set(snap.drifted.map((d) => d.targetId)).size} 个目标出口偏离`;
    leftStatusLamp = "red";
    leftStatusTxt = "漂移告警";
  } else if (!watchOnly && isLocked && (snap.networkState === "reconnecting" || snap.confirmingTargets.length > 0 || snap.sessionState === "tripped_down" || snap.sessionState === "tripped_prerequisite")) {
    guideText += ` ${snap.firewallDetail}`;
  } else if (hasResidualFirewall || ["residual_armed", "preparing"].includes(snap.firewallState)) {
    guideCls = "gc-amber";
    guideText = snap.firewallDetail;
    leftStatusLamp = "amber";
    leftStatusTxt = watchOnly ? "旧规则待清理" : isLocked ? "监控中" : "未锁定";
    dialCls = "dial-locked-warn";
    arcStroke = "#d99007";
    pillCls = "sp-amber";
    pillIcon = "alertTriangle";
    pillTxt = fwLabel;
  } else if (isLocked && effectiveLevel === "hardcore" && !snap.sessionVerified) {
    guideCls = "gc-amber";
    guideText = snap.firewallDetail;
    leftStatusLamp = "amber";
    leftStatusTxt = "保护待核验";
    dialCls = "dial-locked-warn";
    arcStroke = "#d99007";
    pillCls = "sp-amber";
    pillIcon = "alertTriangle";
    pillTxt = fwLabel;
  } else if (snap.firewallState === "armed_verified") {
    if (guideCls === "gc-green") guideText += ` ${snap.firewallDetail}`;
    if (pillCls === "sp-green") pillTxt = fwLabel;
  }
  if (snap.networkState === "reconnecting" || snap.confirmingTargets.length > 0) {
    if (leftStatusLamp === "green") {
      leftStatusLamp = "amber";
      leftStatusTxt = snap.confirmingTargets.length > 0 ? "出口变化复核中" : "网络恢复观察中";
    }
  }
  const watchStatus = snap.watchRechecking ? "rechecking" : snap.watchStatus;
  const watchAlert = watchOnly && isLocked && (watchStatus === "active" || watchStatus === "direct");
  const watchPending = watchOnly && isLocked && (watchStatus === "rechecking" || watchStatus === "unavailable"
    || watchStatus === "recovering" || watchStatus === "idle_unconfirmed");
  const watchCardHasGuide = watchAlert && !ipDegradedToNode && snap.drifted.some(d => d.reason === snap.watchMessage);
  if (watchOnly) {
    lockBtnIcon = isLocked ? "stop" : "monitor";
    lockBtnTxt = isLocked ? "停止监测" : "开始监测";
    lockComboCls = isLocked ? "style-unlock" : canLock ? "style-lock" : "style-disabled";
    // Runtime risk and the historical unread count have separate lifecycles.
    if (!hasResidualFirewall && snap.firewallSeverity !== "danger" && !snap.rebindRequired) {
      if (watchAlert || watchPending) {
        const primaryDrift = watchStatus === "direct" ? snap.drifted.find(d => d.kind === "direct") : snap.drifted[0];
        const title = watchStatus === "direct" ? "出现 DIRECT 直连"
          : watchStatus === "active" ? "出口变化"
          : watchStatus === "rechecking" ? "正在复核原监测基准"
          : watchStatus === "recovering" ? "正在确认恢复"
          : watchStatus === "idle_unconfirmed" ? "等待新流量验证"
          : "暂时无法核验";
        leftStatusLamp = watchAlert ? "red" : "amber";
        leftStatusTxt = watchStatus === "rechecking" ? "基准复核中" : title;
        dialCls = watchAlert ? "dial-tripped" : "dial-locked-warn";
        arcStroke = watchAlert ? "#d1342c" : "#d99007";
        dashOffset = watchAlert ? 0 : C * 0.15;
        pillCls = watchAlert ? "sp-red" : "sp-amber";
        pillIcon = watchAlert ? "alertOctagon" : watchStatus === "unavailable" ? "alertTriangle" : "clock";
        pillTxt = title;
        centerMain = watchAlert ? primaryDrift?.actualDisplay ?? "出口变化"
          : watchStatus === "unavailable" ? "监测受限" : "复核中";
        centerSub = watchAlert ? primaryDrift?.targetName ?? "详情见记录"
          : watchStatus === "idle_unconfirmed" ? "异常连接已结束" : "继续使用原基准";
        guideCls = watchAlert ? "gc-red" : "gc-amber";
        guideText = snap.watchMessage ?? (watchAlert ? "请检查原节点和分流规则，监测不会断开连接。"
          : watchStatus === "idle_unconfirmed" ? "异常连接已结束，等待新流量验证。"
          : watchStatus === "recovering" ? "持续观察至少 30 秒，确认出口是否稳定。"
          : watchStatus === "unavailable" ? "请检查 Clash 控制器和网络连接。" : "正在复核原监测基准。");
      } else if (isLocked && leftStatusLamp === "green") {
        leftStatusTxt = "持续监测中";
      }
    }
  }
  if (ipDegradedToNode && isLocked) {
    guideText += watchOnly ? " 部分目标仅监测节点，后续实测 IP 不会自动成为基准。" : " 仅锁定节点，尚未锁定 IP。要锁定 IP，请解锁后重检并确认。";
  }
  const driftIds = new Set(snap.drifted.map((d) => d.targetId));
  const displayTargetId =
    selectedTargetId && activeTargets.some((t) => t.id === selectedTargetId)
      ? selectedTargetId
      : activeTargets[0]?.id ?? null;

  const displayedTarget = displayTargetId
    ? activeTargets.find((t) => t.id === displayTargetId) ?? null
    : null;
  const displayed = displayTargetId ? report?.observations[displayTargetId] : undefined;
  const coreSharedChecks = report ? report.sharedChecks.filter((c) => c.number <= 6) : [];
  const refSharedChecks = report ? report.sharedChecks.filter((c) => c.number >= 7) : [];
  const sharedIssueCount = coreSharedChecks.filter((c) => c.status === "fail" || c.status === "warn").length;
  const sharedPendingCount = coreSharedChecks.filter((c) => c.status === "pending").length;
  const sharedVerified = coreSharedChecks.length === 6 && coreSharedChecks.every((c) => c.status === "pass");
  const reportOutdated = snap.reportStale || snap.reportExpired;

  const primaryTargetNode = (() => {
    const targetPriority = (target: WatchTarget) => {
      const obs = report?.observations[target.id];
      return driftIds.has(target.id) || snap.degradedTargets.includes(target.id) || snap.degradedTargets.includes(target.name)
        || snap.confirmingTargets.includes(target.id)
        || obs?.reachable === false || obs?.directDetected || obs?.probeChainMismatch
        || report?.perTargetChecks[target.id]?.some(check => check.status === "fail") ? 0 : 1;
    };
    for (const target of [...activeTargets].sort((left, right) => targetPriority(left) - targetPriority(right))) {
      const obs = report?.observations[target.id];
      const leaf = obs?.proxyChain[0];
      if (leaf) return leaf;
      const baseLeaf = snap.session?.baselines[target.id]?.proxyChain[0];
      if (baseLeaf) return baseLeaf;
      if (targetPriority(target) === 0) return null;
    }
    return null;
  })();

  const allTargetsUnreachable =
    !!report &&
    report.clashUp &&
    activeTargets.length > 0 &&
    activeTargets.every((t) => {
      const obs = report.observations[t.id];
      return obs?.reachable === false || (obs?.reachable !== true && !obs?.probeMaskedIp && (obs?.evidence === "c" || obs?.evidence === "u"));
    });

  const showBlameCard =
    diagnosis || diagnosing || (!isScanning &&
    (hardBlocked ||
      snap.rebindRequired ||
      serviceUnavailable ||
      snap.firewallState === "recovery_failed" ||
      snap.sessionState === "tripped_down" ||
      (snap.sessionState === "evidence_insufficient" &&
        snap.networkState !== "reconnecting" &&
        (!report || !report.clashUp || !report.tunVerified || allTargetsUnreachable)) ||
      (!!report && !report.clashUp) ||
      (isLocked && allTargetsUnreachable && snap.sessionState !== "locked_green" && snap.sessionState !== "locked_with_warnings")));

  const quickBlame = (() => {
    if (diagnosing && !diagnosis) {
      return {
        isFault: false,
        badgeText: "排查中",
        headline: "正在检查 4 段链路",
        subline: "仅检查本机状态和 Clash 代理链路，不会更改网络设置。",
        hint: "",
        strips: [],
      };
    }
    if (diagnosis) {
      const segFw = diagnosis.segments.find((s) => s.id === "firewall");
      const segClash = diagnosis.segments.find((s) => s.id === "clash");
      const segTarget = diagnosis.segments.find((s) => s.id === "target");
      const verdict = diagnosis.firewallVerdict ?? "unknown";
      const isFault = verdict !== "clear";
      return {
        isFault,
        badgeText:
          verdict === "unknown"
            ? "防火墙核验中断"
            : verdict === "blocking"
              ? "防火墙正在拦截流量"
              : "防火墙未拦截 Clash",
        headline: diagnosis.headline,
        subline: diagnosis.subline,
        hint: diagnosis.actionHint,
        strips: [
          { shortTitle: segFw?.shortTitle ?? "防火墙", badge: segFw?.badge ?? "未能确认", tone: segFw?.tone ?? "warn", detail: segFw?.detail ?? "" },
          { shortTitle: segClash?.shortTitle ?? "Clash 网卡", badge: segClash?.badge ?? "未能确认", tone: segClash?.tone ?? "warn", detail: segClash?.detail ?? "" },
          { shortTitle: segTarget?.shortTitle ?? "目标节点", badge: segTarget?.badge ?? "未能确认", tone: segTarget?.tone ?? "warn", detail: segTarget?.detail ?? "" },
        ],
      };
    }
    if (hardBlocked) {
      const verifiedHard = snap.firewallState === "hard_blocked" && !serviceUnavailable;
      return {
        isFault: true,
        badgeText: verifiedHard ? "防火墙正在拦截流量" : "断流残留·内核未核验",
        headline: verifiedHard
          ? "当前断网由 VaneLock 紧急断流引起"
          : "检测到紧急断流记录残留（内核未核验），可能仍在拦截全网",
        subline: verifiedHard
          ? "紧急断流模式会拦截本机全部非局域网出站流量（包括 Clash）。"
          : "当前无法核验内核规则，但磁盘保留了紧急断流记录，不能排除防火墙仍在阻断全部公网流量。",
        hint: "确认敏感客户端已退出或需要恢复联网时，点下方「关闭防火墙」清理规则；如管理员撤防也无响应，请保存工作并重启电脑。",
        strips: [
          { shortTitle: "防火墙", badge: verifiedHard ? "紧急断流中" : "断流残留·未核验", tone: "err", detail: verifiedHard ? "主动拦截全部外网出站" : "内核状态未核验，可能仍在阻断全网" },
          { shortTitle: "Clash 网卡", badge: clashUp ? "本机在线" : "未运行", tone: clashUp ? "ok" : "warn", detail: "解除断流前无法外连" },
          { shortTitle: "目标节点", badge: verifiedHard ? "已被拦截" : "暂停判断", tone: "warn", detail: "等待解除紧急断流" },
        ],
      };
    }
    if (snap.rebindRequired) {
      return {
        isFault: true,
        badgeText: "防火墙正在拦截流量",
        headline: "当前断网由 VaneLock 防火墙引起：Clash 换了新虚拟网卡",
        subline: `防火墙仍只放行旧网卡，而 Clash 当前已切换至 ${report?.tunDevice ?? "新网卡"}，导致新流量被拦住。`,
        hint: snap.firewallArmingSupported
          ? "无需卸载软件，点下方「重新绑定当前 TUN」即可 2 秒恢复联网。"
          : "请先清理旧版残留防火墙，再开始监测。",
        strips: [
          { shortTitle: "防火墙", badge: "绑定旧网卡", tone: "err", detail: "规则未放行新 TUN 网卡" },
          { shortTitle: "Clash 网卡", badge: report?.tunDevice ? `已切 ${report.tunDevice}` : "已变更", tone: "warn", detail: "Clash 重建了虚拟网卡" },
          { shortTitle: "目标节点", badge: "受阻未达", tone: "warn", detail: "清理或重绑后恢复" },
        ],
      };
    }
    const fwUnverified =
      serviceUnavailable ||
      snap.firewallState === "recovery_failed" ||
      snap.firewallState === "residual_armed" ||
      snap.firewallState === "preparing" ||
      snap.firewallState === "recovering";
    if (fwUnverified) {
      const fwBadge = serviceUnavailable
        ? !snap.firewallArmingSupported
          ? "旧版服务待卸载"
          : service.state === "version_mismatch"
            ? "服务需更新"
            : "服务未运行"
        : snap.firewallState === "recovery_failed"
          ? "状态异常"
          : "记录未核验";
      return {
        isFault: true,
        badgeText: "防火墙核验中断",
        headline: serviceUnavailable
          ? "防火墙核验中断：无法确认当前是否正在影响联网"
          : snap.firewallState === "recovery_failed"
            ? "VaneLock 防火墙状态异常或无响应，可能正在影响联网"
            : "检测到未核验的防火墙记录，无法排除防火墙影响",
        subline: snap.firewallDetail,
        hint: "请暂停敏感业务，尝试清除残留防火墙；如果管理员撤防也长时间无响应，请保存工作并重启电脑。",
        strips: [
          { shortTitle: "防火墙", badge: fwBadge, tone: "err", detail: snap.firewallDetail },
          { shortTitle: "Clash 网卡", badge: clashUp ? "在线" : "离线/无响应", tone: clashUp ? "warn" : "err", detail: "请先核验或清理防火墙状态" },
          { shortTitle: "目标节点", badge: "暂停判断", tone: "warn", detail: "防火墙核验恢复后再复测" },
        ],
      };
    }
    if (!clashUp || (report && !report.tunVerified)) {
      const armedVerified = snap.firewallState === "armed_verified";
      return {
        isFault: false,
        badgeText: armedVerified ? "防裸连按预期兜底" : "防火墙未开启",
        headline: !clashUp
          ? armedVerified
            ? "Clash 已离线（VaneLock 正按预期拦住裸连以防泄露真实 IP）"
            : "Clash 未运行，代理通道不可用"
          : "Clash 虚拟网卡（TUN）未接管",
        subline: armedVerified
          ? "开启硬核防裸连后，Clash 退出或关闭 TUN 时系统会自动阻断直连，防止敏感客户端裸连。"
          : "本地未检测到可用的 Clash 核心或 TUN 虚拟网卡。",
        hint: "请打开 Clash Verge 并开启 TUN 模式，恢复后点击圆盘重测。",
        strips: [
          { shortTitle: "防火墙", badge: armedVerified ? "防裸连生效" : "未开启", tone: "ok", detail: snap.firewallDetail },
          { shortTitle: "Clash 网卡", badge: !clashUp ? "已离线" : "TUN 未开", tone: "err", detail: "Clash 核心或 TUN 不可用" },
          { shortTitle: "目标节点", badge: "等待 Clash", tone: "warn", detail: "Clash 恢复后自动复测" },
        ],
      };
    }
    const nodeName = primaryTargetNode ?? "当前代理节点";
    const fwOk = snap.firewallState === "armed_verified" || snap.firewallState === "disabled" || snap.firewallState === "read_only_preview";
    return {
      isFault: false,
      badgeText: snap.firewallState === "disabled" || snap.firewallState === "read_only_preview" ? "防火墙未开启" : "防火墙未拦截 Clash",
      headline: `不是 VaneLock 断的网：代理节点 ${nodeName} 当前无响应或暂无可用回显`,
      subline:
        snap.firewallState === "disabled" || snap.firewallState === "read_only_preview"
          ? "系统防裸连防火墙未开启，当前无法访问通常是因为代理节点超时或宽带波动。"
          : "底层防火墙已核验正常放行 Clash 虚拟网卡（仅拦绕过 Clash 的裸连），但经由代理节点探测未拿到响应。",
      hint: "点击「4 段断网排查」，检查是当前节点还是整条代理链路出了问题。",
      strips: [
        { shortTitle: "防火墙", badge: snap.firewallState === "disabled" || snap.firewallState === "read_only_preview" ? "未开启" : fwOk ? "未拦截 Clash" : "待核验", tone: fwOk ? "ok" : "warn", detail: snap.firewallDetail },
        { shortTitle: "Clash 网卡", badge: report?.tunDevice ? `${report.tunDevice} 正常` : "正常", tone: "ok", detail: "Clash 在线且 TUN 已接管" },
        { shortTitle: "目标节点", badge: "无响应/缺样本", tone: "err", detail: `${nodeName} 探测未返回` },
      ],
    };
  })();

  const showTopbarUpdate =
    !!updateSnap &&
    (updateSnap.phase === "available" ||
      updateSnap.phase === "downloading" ||
      updateSnap.phase === "downloaded" ||
      updateSnap.phase === "installing" ||
      (updateSnap.phase === "error" && (updatePopoverOpen || !!updateSnap.release)));
  const updatePct =
    updateSnap && updateSnap.totalBytes > 0
      ? Math.min(100, Math.round((updateSnap.downloadedBytes / updateSnap.totalBytes) * 100))
      : 0;
  const installError = installGate?.key === gateKey ? installGate.reason : "正在核验安装条件…";
  const updateBlockedByFirewallOnly = !isLocked && (hasResidualFirewall || !!snap.staleRecords);
  const updateBlockedByLock = installError !== null || !!busy;
  const updateBlockReason = installError ?? (watchOnly && isLocked
    ? "更新期间会短暂暂停监测，重启后继续使用当前基准。" : null);

  return (
    <div
      className={watchOnly ? "app-frame watch-only" : "app-frame"}
      onClick={() => {
        if (ddOpen) setDdOpen(false);
        if (updatePopoverOpen) setUpdatePopoverOpen(false);
      }}
    >
      {/* Unified Ceramic Top Status & Emerald Lock Bar */}
      <div className="app-topbar">
        <div className="status-cluster">
          <span className="lock-status-hint">
            <Lamp tone={leftStatusLamp} size={11} />
            <span>{leftStatusTxt}</span>
          </span>
          {watchOnly && !hasResidualFirewall && !snap.staleRecords ? (
            <span className="phase-pill sp-gray" title="仅记录提醒，不会断开连接或更改防火墙">仅记录不断网</span>
          ) : (
            <span className={`phase-pill sp-${fwTone}`} title={snap.firewallDetail}>{fwLabel}</span>
          )}
        </div>

        <div className="topbar-right">
          {showTopbarUpdate && updateSnap && (
            <div className="update-anchor" onClick={(e) => e.stopPropagation()}>
              <button
                className={`update-chip ${
                  updateSnap.phase === "error"
                    ? "is-error"
                    : updateSnap.phase === "downloaded" && !installError
                      ? "is-ready"
                      : ""
                }`}
                onClick={() => {
                  setDdOpen(false);
                  setUpdatePopoverOpen((v) => !v);
                }}
                title={
                  updateSnap.release
                    ? `新版本 v${updateSnap.release.version} · 点击查看并下载更新`
                    : "应用更新"
                }
              >
                <Icon name={updateSnap.phase === "error" ? "alertTriangle" : "download"} size={12} />
                <span>
                  {updateSnap.phase === "downloading"
                    ? `${updatePct}%`
                    : updateSnap.phase === "downloaded"
                      ? installError ? "已下载" : "可安装"
                      : updateSnap.phase === "installing"
                        ? "安装中"
                        : updateSnap.phase === "error"
                          ? "更新失败"
                          : "新版本"}
                </span>
                <span className="update-dot" aria-hidden="true" />
              </button>

              {updatePopoverOpen && (
                <div className="update-popover">
                  <div className="update-popover-hd">
                    <div>
                      <div className="update-popover-title">
                        {updateSnap.phase === "downloading"
                          ? `正在下载 v${updateSnap.release?.version ?? ""}`
                          : updateSnap.phase === "downloaded"
                            ? `v${updateSnap.release?.version ?? ""} 已校验就绪`
                            : updateSnap.phase === "installing"
                              ? `正在安装 v${updateSnap.release?.version ?? ""}…`
                              : updateSnap.phase === "error"
                                ? "更新未完成"
                                : `发现新版本 v${updateSnap.release?.version ?? ""}`}
                      </div>
                      <div className="update-popover-sub">
                        当前 v{updateSnap.currentVersion} · GitHub Releases
                      </div>
                    </div>
                    <button
                      className="update-popover-close"
                      aria-label="关闭更新弹窗"
                      onClick={() => setUpdatePopoverOpen(false)}
                    >
                      ×
                    </button>
                  </div>

                  {updateSnap.message && (
                    <div
                      className="update-popover-msg"
                      style={updateSnap.phase === "error" ? { color: "var(--red-text)" } : undefined}
                    >
                      {updateSnap.message}
                    </div>
                  )}

                  {updateSnap.phase === "downloading" && (
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      <div className="update-progress-track">
                        <div className="update-progress-fill" style={{ width: `${Math.max(6, updatePct)}%` }} />
                      </div>
                      <div className="update-popover-sub">
                        {formatBytes(updateSnap.downloadedBytes)} / {formatBytes(updateSnap.totalBytes)} ({updatePct}%)
                      </div>
                    </div>
                  )}

                  {updateSnap.release && updateSnap.release.notes.length > 0 && (
                    <ul className="update-notes">
                      {updateSnap.release.notes.map((line, idx) => (
                        <li key={idx}>{line}</li>
                      ))}
                    </ul>
                  )}

                  {updateSnap.phase === "downloaded" && updateBlockReason && (
                    <div className="update-popover-warn">
                      {updateBlockReason}
                    </div>
                  )}

                  <div className="update-popover-actions">
                    {updateSnap.phase === "available" && updateSnap.release && (
                      <button
                        className="btn btn-sm btn-green"
                        onClick={() => void handleDownloadUpdate()}
                      >
                        <Icon name="download" size={12} />
                        <span>下载更新 ({formatBytes(updateSnap.release.sizeBytes)})</span>
                      </button>
                    )}
                    {updateSnap.phase === "downloading" && (
                      <button className="btn btn-sm" disabled>
                        下载校验中…
                      </button>
                    )}
                    {updateSnap.phase === "downloaded" && updateBlockedByFirewallOnly && (
                      <button
                        className="btn btn-sm btn-danger"
                        disabled={!!busy}
                        onClick={() => {
                          setUpdatePopoverOpen(false);
                          setModal({ type: "clear", drill: false });
                        }}
                      >
                        {watchOnly ? "清理旧版规则" : "关闭防火墙"}
                      </button>
                    )}
                    {updateSnap.phase === "downloaded" && (
                      <button
                        className="btn btn-sm btn-green"
                        disabled={updateBlockedByLock}
                        onClick={() => void handleInstallUpdate()}
                      >
                        <Icon name="download" size={12} />
                        <span>立即安装并重启</span>
                      </button>
                    )}
                    {updateSnap.phase === "error" && (
                      <button
                        className="btn btn-sm btn-green"
                        onClick={() =>
                          void (updateSnap.release ? handleDownloadUpdate() : handleCheckUpdates())
                        }
                      >
                        <Icon name="refresh" size={12} />
                        <span>重试</span>
                      </button>
                    )}
                    {updateSnap.release && (
                      <button
                        className="btn btn-sm"
                        onClick={() => {
                          void invoke("open_external_url", { url: updateSnap.release!.releasePageUrl }).catch((e) =>
                            showToast(`无法打开浏览器：${String(e)}`)
                          );
                        }}
                      >
                        发布说明
                      </button>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          <div className={`lock-combo ${lockComboCls}`} onClick={(e) => e.stopPropagation()}>
          <button
            className="lock-main-btn"
            disabled={!!busy || (isScanning && !(watchOnly && isLocked)) || (!isLocked && !canLock)}
            onClick={handleLockClick}
            title={!isLocked && !canLock ? (snap.lockBlockReason ?? "请先完成有效检测") : snap.phaseNotice}
          >
            {busy === "lock_session" || busy === "force_lock" || busy === "unlock_session" || busy === "prepare_unlock" ? (
              <>
                <span className="btn-spinner" aria-hidden="true" />
                <span>
                  {watchOnly
                    ? busy === "unlock_session" ? "停止中…" : "开始监测中…"
                    : busy === "lock_session" || busy === "force_lock"
                    ? "锁定中…"
                    : busy === "unlock_session"
                      ? "解锁中…"
                      : "准备解锁…"}
                </span>
              </>
            ) : (
              <>
                <Icon name={lockBtnIcon} size={13} />
                <span>{lockBtnTxt}</span>
              </>
            )}
          </button>
          {!isLocked && snap.firewallArmingSupported && (
            <button
              className="lock-dd-btn"
              disabled={!!busy || isScanning}
              onClick={() => setDdOpen((v) => !v)}
            >
              {lvlShort} ▾
            </button>
          )}
          {!isLocked && snap.firewallArmingSupported && ddOpen && (
            <div className="dd-menu">
              <div
                className={`dd-item ${snap.lockLevel === "standard" ? "selected" : ""}`}
                onClick={() => handlePickLevel("standard")}
              >
                <span className="dd-item-label">
                  <Icon name="shield" size={13} />
                  <span>标准锁定</span>
                </span>
                <span>{snap.lockLevel === "standard" ? <Icon name="check" size={13} /> : null}</span>
                <div className="dd-tip">
                  <strong>标准策略 · 实时监控与自动断连</strong>
                  不改动系统防火墙，避免内核锁风险。发现目标走偏节点或命中 DIRECT 时，自动经 Clash 掐断已确认的异常连接并留档复核。
                </div>
              </div>
              <div
                className={`dd-item ${snap.lockLevel === "hardcore" ? "selected" : ""}`}
                onClick={() => handlePickLevel("hardcore")}
              >
                <span className="dd-item-label">
                  <Icon name="lock" size={13} />
                  <span>硬核锁定（默认）</span>
                </span>
                <span>{snap.lockLevel === "hardcore" ? <Icon name="check" size={13} /> : null}</span>
                <div className="dd-tip">
                  <strong>硬核策略 · 防裸连与目标止损</strong>
                  {serviceRunning
                      ? "通过服务启用系统防火墙，无需重复授权。"
                      : serviceUnavailable
                        ? "请先在设置中修复或更新服务。"
                        : snap.os === "windows"
                          ? "请以管理员身份启动应用，或安装服务模式。"
                          : "请求管理员权限启用系统防火墙。"}
                </div>
              </div>
              <div className="dd-hint">悬停选项查看策略区别</div>
            </div>
          )}
          </div>
        </div>
      </div>

      {/* Single Main Viewport — 4 Tabs with Drill-Down for Detection Results */}
      {watchOnly && snap.historyError && (
        <div className="watch-storage-error" role="alert">
          <Icon name="alertTriangle" size={14} />
          <span>{snap.historyError}</span>
        </div>
      )}
      <div className="page-body" key={activeTab + (showResultsDetail ? "-detail" : "") + historyEntry}>
        {watchOnly && activeTab === "history" && (
          <HistoryPanel revision={snap.historyRevision} unread={snap.unreadCount}
            acceptSnapshot={acceptSnapshot} showToast={showToast} />
        )}
        {activeTab === "home" && !showResultsDetail && (
          <div className="page-home">
            <button className={`dial-btn ${dialCls}`} onClick={handleScan}>
              <svg className="dial-svg" viewBox="0 0 264 264" aria-hidden="true">
                {/* Stationary 72-tick precision engraved bezel */}
                <g>
                  {DIAL_TICKS.map((t) => (
                    <line
                      key={t.i}
                      className={t.major ? "dial-tick dial-tick-major" : "dial-tick"}
                      x1={t.x1}
                      y1={t.y1}
                      x2={t.x2}
                      y2={t.y2}
                    />
                  ))}
                </g>
                <circle className="ring-track" cx="132" cy="132" r="114" />
                <g className="dial-arc-wrap">
                  <circle
                    key={foregroundScanning ? "scan" : "idle"}
                    className="ring-arc"
                    cx="132"
                    cy="132"
                    r="114"
                    stroke={arcStroke}
                    strokeDasharray={C}
                    strokeDashoffset={dashOffset}
                    style={{ stroke: arcStroke, strokeDashoffset: dashOffset }}
                  />
                </g>
              </svg>

              <span className={`dial-state-pill ${pillCls}`}>
                {pillIcon && <Icon name={pillIcon} size={12} />}
                <span>{pillTxt}</span>
              </span>
              <div className="dial-ip" title={centerMain}>{centerMain}</div>
              <div className="dial-sub" title={centerSub}>{centerSub}</div>
              <span className={`dial-cta ${foregroundScanning ? "cta-scan" : ""}`}>
                {!isScanning && <Icon name="search" size={12.5} />}
                <span>{isScanning ? (snap.backgroundScan ? "后台复检中…" : "扫描中…") : "点击重新检测"}</span>
              </span>
            </button>

            {activeTargets.length > 1 && clashUp && report && (
              <div className="ai-chips">
                {activeTargets.map((t) => {
                  const obs = report.observations[t.id];
                  const checks = report.perTargetChecks[t.id] ?? [];
                  const hasFail = checks.some((c) => c.status === "fail") || !!obs?.directDetected;
                  const hasWarn = checks.some((c) => c.status === "warn");
                  const isDrift = driftIds.has(t.id);
                  const routeOnly = isRouteOnlyTarget(t);
                  const isStaleData = snap.reportExpired || snap.reportStale || watchPending;
                  const lockedIdle =
                    isLocked &&
                    (snap.sessionState === "locked_green" || snap.sessionState === "locked_with_warnings") &&
                    !isDrift &&
                    !hasFail &&
                    !hasWarn &&
                    obs?.evidence === "c" &&
                    !!snap.session?.baselines[t.id];
                  const isHealthyReady =
                    obs?.evidence === "a" || (routeOnly && obs?.evidence === "b") || lockedIdle;
                  const isIpDegraded = !routeOnly && (snap.session
                    ? snap.session.baselines[t.id]?.evidence === "b" : obs?.evidence === "b");
                  const cls = isStaleData
                    ? "stale"
                    : isDrift || hasFail
                      ? "err"
                      : hasWarn || isIpDegraded || !isHealthyReady
                        ? "warn"
                        : "ok";
                  const val = isIpDegraded && isLocked
                    ? watchOnly ? "仅监测节点" : "仅节点 · IP 未锁定"
                    : lockedIdle
                    ? (snap.session!.baselines[t.id].proxyChain[0] ?? exitChipLabel(obs))
                    : exitChipLabel(obs);
                  return (
                    <button
                      key={t.id}
                      className={`ai-chip ${cls} ${focusDial && selectedTargetId === t.id ? "focused" : ""}`}
                      onClick={() => {
                        userPickedTargetRef.current = true;
                        if (focusDial && selectedTargetId === t.id) {
                          setFocusDial(false);
                        } else {
                          setSelectedTargetId(t.id);
                          setFocusDial(true);
                        }
                      }}
                      title={
                        isStaleData
                          ? watchPending ? "监测结果待复核" : "旧体检数据（已过期或配置已变更），请点击圆盘重新检测"
                          : lockedIdle
                            ? "当前空闲 · 规则与代理组未变，持续监听新连接"
                            : focusDial && selectedTargetId === t.id
                              ? "再次点击返回总览"
                              : routeOnly
                                ? "纯路由守卫 · 点击聚焦查看代理节点"
                                : `${obs?.evidenceLabel ?? ""} · 点击聚焦该目标`
                      }
                    >
                      {isStaleData ? (
                        <Lamp tone="gray" size={9} />
                      ) : isDrift || hasFail ? (
                        <Lamp tone="red" size={9} />
                      ) : hasWarn || isIpDegraded || !isHealthyReady ? (
                        <Lamp tone="amber" size={9} />
                      ) : isLocked ? (
                        <Icon name={watchOnly ? "monitor" : "lock"} size={12} />
                      ) : (
                        <Lamp tone="green" size={9} />
                      )}
                      <span>{t.shortName}</span>
                      <span className="ai-chip-ip">{val}</span>
                    </button>
                  );
                })}
              </div>
            )}

            {showBlameCard && (
              <div className={`blame-card ${quickBlame.isFault ? "is-fault" : "is-cleared"}`}>
                <div className="blame-header">
                  <span className={`blame-badge ${quickBlame.isFault ? "is-err" : "is-ok"}`}>
                    <Icon name={quickBlame.isFault ? "alertOctagon" : "shield"} size={12} />
                    <span>{quickBlame.badgeText}</span>
                  </span>
                  {diagnosis && (
                    <span className="blame-plan-tag">
                      已实测 · {new Date(diagnosis.checkedAt).toLocaleTimeString("zh-CN", { hour12: false })}
                    </span>
                  )}
                </div>

                <div className="blame-title">{quickBlame.headline}</div>
                <div className="blame-sub">{quickBlame.subline}</div>
                {diagnosis && (
                  <div className="blame-sub">
                    本次排查目标：{diagnosis.targetName ?? "Clash 默认出口"} · 实际出口节点：{diagnosis.targetNode ?? "未能确认"}
                  </div>
                )}

                <div className="blame-strip">
                  {quickBlame.strips.map((seg, i) => (
                    <div className="blame-seg-wrap" key={seg.shortTitle}>
                      <div className={`blame-seg tone-${seg.tone}`} title={seg.detail}>
                        <span className="blame-seg-dot">
                          {seg.tone === "ok" ? "✓" : seg.tone === "err" ? "✕" : "!"}
                        </span>
                        <div className="blame-seg-body">
                          <div className="blame-seg-name">{seg.shortTitle}</div>
                          <div className="blame-seg-val">{seg.badge}</div>
                        </div>
                      </div>
                      {i < quickBlame.strips.length - 1 && <span className="blame-arrow">→</span>}
                    </div>
                  ))}
                </div>

                <div className="blame-hint">{quickBlame.hint}</div>

                <div className="blame-actions">
                  <button
                    className="btn btn-sm"
                    disabled={diagnosing}
                    onClick={() => void handleDiagnoseConnectivity()}
                  >
                    {diagnosing ? (
                      <>
                        <span className="btn-spinner" aria-hidden="true" />
                        <span>排查 4 段链路中…</span>
                      </>
                    ) : (
                      <>
                        <Icon name="search" size={12} />
                        <span>{diagnosis ? "重新 4 段排查" : "为什么断网？4 段一键排查"}</span>
                      </>
                    )}
                  </button>
                  {diagnosis && !diagOpen && (
                    <button className="btn btn-sm" onClick={() => setDiagOpen(true)}>
                      展开 4 段明细
                    </button>
                  )}
                </div>

                {diagOpen && (
                  <div className="blame-diag-panel">
                    <div className="blame-diag-head">
                      <span>4 段链路排查（仅检查本机状态与 Clash 代理链路）</span>
                      <button className="blame-diag-toggle" onClick={() => setDiagOpen(false)}>
                        收起
                      </button>
                    </div>
                    {diagnosing ? (
                      <div className="blame-diag-loading">正在核验防火墙、TUN 路由与 Clash 节点测速…</div>
                    ) : diagnosis ? (
                      <div className="blame-diag-list">
                        {diagnosis.segments.map((s) => (
                          <div className={`blame-diag-row tone-${s.tone}`} key={s.id}>
                            <div className="blame-diag-row-top">
                              <span className="blame-diag-row-title">{s.title}</span>
                              <span className={`blame-diag-pill tone-${s.tone}`}>{s.badge}</span>
                            </div>
                            <div className="blame-diag-row-detail">{s.detail}</div>
                          </div>
                        ))}
                      </div>
                    ) : null}
                  </div>
                )}
              </div>
            )}

            {(!showBlameCard || watchPending || watchAlert) && (!watchCardHasGuide || hasResidualFirewall) &&
              !(!watchOnly && snap.sessionState === "awaiting_manual_recover"
                && snap.session?.manualRecoveryRequired
                && (snap.lastDriftIncidents?.length ?? 0) > 0
                && guideCls === "gc-amber") && (
                <div className={`guide-card ${guideCls}`}>{guideText}</div>
              )}

            {watchAlert && (
              <section className="drift-action-card" aria-label="当前出口变化">
                {snap.drifted.map((d, index) => (
                  <div className="drift-action-item" key={d.targetId + "-" + index}>
                    <strong>{d.targetName}{d.kind === "direct" ? " · DIRECT 直连" : d.kind === "unstable_ip" ? " · 出口 IP 不稳定" : ""}</strong>
                    <div className="drift-route"><span>基准 {d.expectedDisplay}</span><Icon name="arrowRight" size={12} /><span>观测 {d.actualDisplay}</span></div>
                    <p>{d.reason}</p>
                  </div>
                ))}
                <div className="drift-action-buttons">
                  <button className="btn" onClick={() => setActiveTab("history")}>查看监测记录</button>
                  <button className="btn" disabled={isScanning || !!busy} onClick={handleScan}>重新检测</button>
                </div>
              </section>
            )}

            {!watchOnly && snap.drifted.length > 0 && (
              <section className="drift-action-card" aria-label="出口漂移处置" aria-live="polite">
                <h2><Icon name="alertOctagon" size={15} />出口变化需要处理</h2>
                {snap.drifted.map((drift) => (
                  <div className="drift-action-item" key={`${drift.targetId}-${drift.process}-${drift.host}-${drift.kind}-${drift.firstSeenAt}-${drift.actualDisplay}`}>
                    <strong>{drift.targetName}{drift.kind === "direct" ? " 命中 DIRECT 直连" : drift.kind === "unstable_ip" ? " 出口 IP 不稳定" : drift.kind === "probe_ip" ? " 探针出口发生变化" : " 使用了其他节点"}</strong>
                    <div className="drift-route"><span>原来 {drift.expectedDisplay}</span><Icon name="arrowRight" size={12} /><span>现在 {drift.actualDisplay}</span></div>
                    <p>{drift.reason}</p>
                    <p>进程：{drift.process || "未知"} · 目标：{drift.host || "未知"}</p>
                    <p>首次 {formatIncidentTime(drift.firstSeenAt)} · 最近 {formatIncidentTime(drift.lastSeenAt)} · 已观察 {drift.observations ?? 1} 次</p>
                    {drift.action.requested > 0 ? (
                      <p>已请求切断 {drift.action.requested} 条异常连接，确认关闭 {drift.action.closed} 条；仅针对已复核的异常连接请求止损。
                        {drift.action.stillPresent > 0 && `仍有 ${drift.action.stillPresent} 条连接存在。`}
                        {drift.action.unknown > 0 && `另有 ${drift.action.unknown} 条无法确认关闭结果。`}
                      </p>
                    ) : (
                      <p>本次没有执行连接关闭。只有能明确归属并确认异常的连接才会尝试止损。</p>
                    )}
                  </div>
                ))}
                <p className="drift-action-note">切回原节点前，请暂停向该目标发请求。客户端继续使用时会建立新连接，一次断连无法持续拦截。</p>
                <div className="drift-action-buttons">
                  <button className="btn" disabled={isScanning || !!busy} onClick={handleScan}><Icon name="refresh" size={13} />已切回原节点，重新检测</button>
                  <button className="btn" data-destructive="true" disabled={!!busy} onClick={() => void openUnlockModal()}>解锁并改用新出口</button>
                </div>
              </section>
            )}

            {!watchOnly && snap.drifted.length === 0 &&
              snap.session?.manualRecoveryRequired &&
              (snap.lastDriftIncidents?.length ?? 0) > 0 && (
                <section className="drift-action-card is-history" aria-label="本次锁定期间的历史偏离记录" aria-live="polite">
                  <h2><Icon name="alertTriangle" size={15} />刚才抓到过出口偏离（现已恢复 · 监控未中断）</h2>
                  {(snap.lastDriftIncidents ?? []).map((drift) => (
                    <div className="drift-action-item" key={`${drift.targetId}-${drift.process}-${drift.host}-${drift.kind}-${drift.firstSeenAt}-${drift.actualDisplay}`}>
                      <strong>{drift.targetName}{drift.kind === "direct" ? " 曾命中 DIRECT 直连" : drift.kind === "unstable_ip" ? " 曾出现出口 IP 不稳定" : drift.kind === "probe_ip" ? " 探针出口曾发生变化" : " 曾使用了其他节点"}</strong>
                      <div className="drift-route"><span>基线 {drift.expectedDisplay}</span><Icon name="arrowRight" size={12} /><span>曾偏离至 {drift.actualDisplay}</span></div>
                      <p>{drift.reason}</p>
                      <p>进程：{drift.process || "未知"} · 目标：{drift.host || "未知"}</p>
                      <p>首次 {formatIncidentTime(drift.firstSeenAt)} · 最近 {formatIncidentTime(drift.lastSeenAt)} · 已观察 {drift.observations ?? 1} 次</p>
                      {drift.action.requested > 0 && (
                        <p>当时已请求切断 {drift.action.requested} 条异常连接，确认关闭 {drift.action.closed} 条。</p>
                      )}
                    </div>
                  ))}
                  <p className="drift-action-note">
                    {snap.manualRecoveryBlockedReason ??
                      (effectiveLevel === "hardcore" && snap.firewallState === "armed_verified"
                        ? "监控与防裸连全程仍在运行。看完记录（或补齐 Clash 规则）后，点下方「已知晓，恢复绿灯」收起本次提醒即可；不会解锁，也不会重装防火墙。"
                        : "实时监控与异常断连仍在运行。看完记录（或补齐 Clash 规则）后，点下方「已知晓，恢复绿灯」收起本次提醒即可；不会解锁当前会话。")}
                  </p>
                </section>
              )}

            <div className="action-row">
              {snap.rebindRequired && snap.firewallArmingSupported && (
                <button className="btn btn-amber" disabled={!!busy || isScanning} onClick={() => setModal({ type: "rebind" })}>重新绑定当前 TUN</button>
              )}
              {!watchOnly && snap.session?.manualRecoveryRequired && (
                <button className="btn btn-amber" disabled={!!busy || isScanning || !!snap.manualRecoveryBlockedReason || snap.sessionState !== "awaiting_manual_recover" || !report} title={snap.manualRecoveryBlockedReason ?? undefined} onClick={() => report && setModal({ type: "manual_recover", probeId: report.epoch.probeId, incidentRevision: snap.incidentRevision })}>
                  <Icon name="check" size={13} />
                  <span>已知晓，恢复绿灯</span>
                </button>
              )}
              {!watchOnly && (snap.sessionState === "tripped_drift" ||
                snap.sessionState === "tripped_down" ||
                snap.sessionState === "tripped_prerequisite") && (
                <button className="btn btn-danger" onClick={() => setModal({ type: "offline_rescue" })}>
                  <Icon name="lifebuoy" size={13} />
                  <span>排查与恢复步骤</span>
                </button>
              )}
              {(hasResidualFirewall || hardBlocked || snap.staleRecords) && (
                <button className="btn btn-danger" disabled={!!busy || (watchOnly && isLocked)} onClick={() => setModal({ type: "clear", drill: false })}>
                  <Icon name="unlock" size={13} />
                  <span>{snap.staleRecords && !hasResidualFirewall ? "清除旧版保护记录" : "关闭残留防火墙"}</span>
                </button>
              )}
              <button className="btn-link" onClick={() => setShowResultsDetail(true)}>
                <Icon name="clipboard" size={13} />
                <span>查看检测明细{totalIssues > 0 ? ` (${totalIssues})` : ""}</span>
                <Icon name="arrowRight" size={12} />
              </button>
              <button className="btn-link" disabled={diagnosing} onClick={() => void handleDiagnoseConnectivity()}>
                <Icon name="search" size={13} />
                <span>{diagnosing ? "排查 4 段链路中…" : "4 段断网排查"}</span>
              </button>
            </div>
          </div>
        )}

        {/* Second-Level Drill-Down Page inside "监控": Detection Results */}
        {activeTab === "home" && showResultsDetail && (
          <div>
            <div className="page-title-row">
              <button
                className="drill-back-btn"
                onClick={() => {
                  setShowResultsDetail(false);
                  setFocusDial(false);
                }}
              >
                <Icon name="arrowLeft" size={13} />
                <span>返回监控</span>
              </button>
              <button className="btn" disabled={isScanning} onClick={handleScan}>
                <Icon name="refresh" size={12.5} />
                <span>{isScanning ? "扫描中…" : "重检"}</span>
              </button>
            </div>

            <div className="drill-subtitle">
              {activeTargets.length === 0
                ? "整机防裸连体检（6 项核心底座）"
                : activeTargets.length > 1
                  ? `检测明细 · ${activeTargets.length} 个守卫目标 + 6 项整机底座`
                  : "检测明细（单目标检查 + 6 项整机底座）"}
            </div>

            {!report ? (
              <div className="sec-box" style={{ textAlign: "center", padding: "36px 16px" }}>
                <div style={{ fontSize: 14, fontWeight: 650, marginBottom: 6 }}>
                  {isScanning ? "正在采集本机代理与目标出口证据…" : "尚未生成体检报告"}
                </div>
                <div className="trow-sub">请等待扫描完成，或点击右上角「重检」。</div>
              </div>
            ) : (
              <>
                {(snap.reportStale || snap.reportExpired) && (
                  <div className="freeze-banner">
                    <strong>以下为旧的体检结果</strong>：
                    {snap.reportStale ? "原报告已失效" : "报告已超过 5 分钟有效期"}
                    ，请点右上角「重检」。
                  </div>
                )}

                {!clashUp && (
                  <div className="sec-box sec-box-danger">
                    <strong>根因聚合：{report.controllerError ? "Clash 控制接口异常" : "Clash 当前未运行"}</strong>
                    <div style={{ marginTop: 4 }}>{report.rootCause}</div>
                  </div>
                )}

                {activeTargets.length > 1 && (
                  <div className="res-tabs">
                    {activeTargets.map((t) => {
                      const list = report.perTargetChecks[t.id] ?? [];
                      const hasList = list.length > 0;
                      const issueCount = list.filter((c) => c.status === "fail" || c.status === "warn").length;
                      const hasFail = list.some((c) => c.status === "fail");
                      const hasWarn = list.some((c) => c.status === "warn");
                      const hasPending = list.some((c) => c.status === "pending");
                      const obs = report.observations[t.id];
                      const routeOnly = isRouteOnlyTarget(t);
                      const isStaleData = snap.reportExpired || snap.reportStale || watchPending;
                      const isVerified = obs && (obs.evidence === "a" || obs.evidence === "b");
                      const nodeOnlyBaseline = !routeOnly && snap.session?.baselines[t.id]?.evidence === "b";
                      const tone: LampTone =
                        !clashUp || !hasList || isStaleData || (hasPending && !issueCount)
                          ? "gray"
                          : hasFail
                            ? "red"
                            : hasWarn || nodeOnlyBaseline || !isVerified
                              ? "amber"
                              : obs.evidence === "b" && !routeOnly ? "gray" : "green";
                      const statusLabel =
                        !clashUp || !hasList || (hasPending && !issueCount)
                          ? "待测"
                          : isStaleData
                            ? "旧结果"
                            : issueCount > 0
                              ? `${issueCount} 异常`
                              : !isVerified
                                ? "暂无流量"
                                : routeOnly
                                  ? "路由正常"
                                  : nodeOnlyBaseline ? "仅监测节点" : obs.evidence === "b" ? "仅节点已确认" : "实测出口";
                      return (
                        <button
                          key={t.id}
                          className={`res-tab ${displayTargetId === t.id ? "active" : ""}`}
                          onClick={() => {
                            userPickedTargetRef.current = true;
                            setSelectedTargetId(t.id);
                          }}
                        >
                          <Lamp tone={tone} size={9} />
                          <span>{t.shortName}</span>
                          <span style={{ fontSize: 10.5, opacity: 0.78 }}>{statusLabel}</span>
                        </button>
                      );
                    })}
                  </div>
                )}

                {displayTargetId && activeTargets.length > 0 && (
                  <div className="sec-box">
                    <div className="sec-box-hd">
                      <span className="sec-box-hd-title">
                        <Icon name="target" size={14} />
                        <span>{displayedTarget?.name ?? ""}</span>
                      </span>
                      <span
                        className={`tag ${
                          displayed?.directDetected
                            ? "tag-fail"
                            : snap.reportStale || snap.reportExpired || (displayTargetId && !isRouteOnlyTarget(displayedTarget) && snap.session?.baselines[displayTargetId]?.evidence === "b")
                              ? "tag-warn"
                            : displayed?.evidence === "a" ||
                                (isRouteOnlyTarget(displayedTarget) && displayed?.evidence === "b")
                              ? "tag-pass"
                              : "tag-info"
                        }`}
                      >
                        {exitHeaderLabel(displayedTarget, displayed)}
                      </span>
                    </div>
                    {displayedTarget && (
                      <div className="trow-sub" style={{ marginBottom: 4 }}>
                        检测标准：
                        {isRouteOnlyTarget(displayedTarget)
                          ? "纯路由守卫（不测 IP，只核验代理链与防直连）"
                          : displayedTarget.policy === "strict_residential"
                            ? "严格住宅（本土宽带 ASN + 非机房/代理）· 可在设置中切换"
                            : displayedTarget.policy === "clean_non_hosting"
                              ? "干净非机房（非机房且无代理风险标记）· 可在设置中切换"
                              : "地区合规（支持区 + 0 直连不漂移）· 可在设置中切换"}
                      </div>
                    )}
                    {!isRouteOnlyTarget(displayedTarget) && (displayed?.evidence === "b" || (displayTargetId && snap.session?.baselines[displayTargetId]?.evidence === "b")) && !displayed?.directDetected && (
                      <div className="trow-sub">
                        {displayTargetId && snap.session?.baselines[displayTargetId]?.evidence === "b" ? watchOnly ? "此目标仅监测节点，后续实测 IP 不参与比较。要改用 IP 基准，请停止监测，重检后重新开始。" : "本目标仅锁定节点，尚未锁定 IP。此处即使显示新的实测 IP，也不能用于比较 IP 漂移；请解锁、重检并确认后建立新的 IP 基线。" : "本目标当前暂未拿到公网 IP 回显，仅已确认代理链。"}
                      </div>
                    )}
                    {(report.perTargetChecks[displayTargetId] ?? []).length === 0 ? (
                      <div className="trow-sub" style={{ padding: "8px 0" }}>
                        该目标为新增项，请点击右上角「重检」。
                      </div>
                    ) : (
                      (report.perTargetChecks[displayTargetId] ?? []).map((item: CheckItem) => (
                        <CheckRow key={item.number} item={item} />
                      ))
                    )}
                  </div>
                )}

                <div className="sec-box">
                  <div className="sec-box-hd">
                    <span className="sec-box-hd-title">
                      <Icon name="monitor" size={14} />
                      <span>整机防漏底座（6 项核心体检）</span>
                    </span>
                    <span
                      className={`tag ${
                        reportOutdated
                          ? "tag-pending"
                          : sharedIssueCount > 0
                          ? "tag-fail"
                          : sharedPendingCount > 0 || !sharedVerified
                            ? "tag-pending"
                            : "tag-pass"
                      }`}
                    >
                      {reportOutdated
                        ? "旧报告 · 请复核"
                        : sharedIssueCount > 0
                        ? `${sharedIssueCount} 项异常`
                        : sharedPendingCount > 0
                          ? `${sharedPendingCount} 项待恢复`
                          : sharedVerified ? "本次检查通过" : "证据范围见明细"}
                    </span>
                  </div>
                  {coreSharedChecks.map((item) => (
                    <CheckRow key={item.number} item={item} />
                  ))}
                </div>

                {refSharedChecks.length > 0 && (
                  <div className="sec-box sec-box-muted">
                    <div className="sec-box-hd">
                      <span className="sec-box-hd-title">
                        <Icon name="clipboard" size={14} />
                        <span>浏览器与补充检查</span>
                      </span>
                      <span className="tag tag-info">以逐项结论为准</span>
                    </div>
                    {refSharedChecks.map((item) => (
                      <CheckRow key={item.number} item={item} />
                    ))}
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {activeTab === "verify" && (
          <div>
            <div className="page-title-row">
              <span className="page-title">
                <Icon name="search" size={15} />
                <span>IP 风险画像（HTTPS 多源 · 0 密码）</span>
              </span>
            </div>
            <div className="modal-body" style={{ marginBottom: 10 }}>
              输入任意纯 IPv4 地址（0 密码，不改 Clash），并发通过 HTTPS 查询 ipwho.is、ipquery.io（机房/代理标记）、RDAP 官方产权库与 RIPEstat BGP，提供客观风险证据。
            </div>
            <div style={{ display: "flex", gap: 8, marginBottom: 12 }}>
              <input
                className="input-field"
                value={ipQuery}
                onChange={(e) => {
                  ipReqSeqRef.current += 1;
                  setIpLoading(false);
                  setIpQuery(e.target.value);
                  setIpReport(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !ipLoading) handleInspectIp();
                }}
                placeholder="输入公网 IPv4（例如 1.1.1.1）"
              />
              <button className="btn btn-ai" disabled={ipLoading || !ipQuery.trim()} onClick={handleInspectIp}>
                {ipLoading ? "查询中…" : "查询"}
              </button>
            </div>

            {ipReport && (
              <div className="sec-box">
                <div className="sec-box-hd">
                  <span>
                    {ipReport.maskedIp} {ipReport.cached ? "· 缓存" : ""}
                  </span>
                  <span
                    className={`tag ${
                      ipReport.verdictCode === "strong_residential"
                        ? "tag-pass"
                        : ipReport.verdictCode === "hosting_or_proxy" || ipReport.verdictCode === "conflict"
                          ? "tag-fail"
                          : "tag-warn"
                    }`}
                  >
                    {ipReport.verdict}
                  </span>
                </div>
                <div className="modal-body" style={{ marginBottom: 8 }}>
                  {ipReport.summary}
                </div>
                <div className="ip-meta">
                  <div>归属: {ipReport.country ?? "-"} / {ipReport.region ?? "-"}</div>
                  <div>ASN: {ipReport.asn ?? "-"} ({ipReport.asnClassification})</div>
                  <div>ISP / Org: {ipReport.isp ?? "-"} / {ipReport.org ?? "-"}</div>
                  <div>RDAP: {ipReport.rdapName ?? "-"} ({ipReport.rdapHandle ?? "-"})</div>
                  <div>BGP 前缀: {ipReport.bgpPrefix ?? "-"}</div>
                </div>
                <div className="ip-sources">
                  {ipReport.sources.map((s) => (
                    <div key={s.source} className="ip-source-row">
                      <strong>{s.source}</strong>
                      <span className={s.ok ? "ip-source-ok" : "ip-source-warn"}>{s.detail}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {activeTab === "drills" && (
          <div>
            <div className="page-title-row">
              <span className="page-title">
                <Icon name={snap.firewallArmingSupported ? "flask" : "lifebuoy"} size={15} />
                {snap.firewallArmingSupported ? "防裸连自检演习" : "4 段断网排查"}
              </span>
              {watchOnly && (
                <button className="drill-back-btn" onClick={() => setActiveTab("home")}>
                  <Icon name="arrowLeft" size={13} /> 返回监控
                </button>
              )}
            </div>
            {snap.firewallArmingSupported && (
              <>
                <div className="policy-legend" style={{ marginTop: -4, marginBottom: 10 }}>
                  检查规则与有限范围的连通性结果。此演习不能替代物理网卡抓包，也不能单独证明零泄漏（<strong>平时日常使用无需点这页</strong>）。
                </div>
                <section className="sec-box drill-card">
                  <div className="drill-row">
                    <div>
                      <strong>系统防裸连防火墙</strong>
                      <div className="trow-sub" style={{ marginTop: 2 }}>
                        底层驱动：{firewallInfo?.name ?? "读取中…"}
                        <span className={`phase-pill sp-${serviceTone} service-drill-badge`}>{serviceRunning ? "服务模式" : serviceInstalled ? "服务模式待修复" : "按需授权"}</span>
                      </div>
                    </div>
                    <span className={`phase-pill sp-${fwTone}`}><Lamp tone={fwTone} size={8} /> {fwLabel}</span>
                  </div>
                  <div className="trow-sub">
                    {snap.firewallSeverity === "success"
                      ? serviceRunning
                        ? "内核规则和当前 TUN 绑定均已核验。"
                        : "本次启用时已核验，当前 TUN 网卡身份一致。"
                      : snap.firewallDetail}
                    {snap.firewallState === "disabled" && !isLocked && " 请先确认防火墙已开启，再按步骤演习。"}
                    {snap.firewallState === "armed_verified" && isLocked && " 第 3 步会同时解除本次锁定。"}
                  </div>
                  <div className="service-drill-mode">
                    <span className="trow-sub">{authorizationDetail}</span>
                    <button className="btn" onClick={openServiceSettings}>服务模式设置</button>
                  </div>
                  {snap.firewallState === "disabled" && !isLocked && !serviceUnavailable && (
                    <div className="drill-actions">
                      <button
                        className="btn btn-green"
                        disabled={!!busy || isLocked || isScanning}
                        onClick={() => void runFirewall("arm_firewall_preview")}
                      >
                        {busy === "arm_firewall_preview" ? "正在开启…" : "开启防裸连防火墙"}
                      </button>
                    </div>
                  )}
                  {!isLocked && snap.firewallState !== "disabled" && (
                    <div className="drill-actions">
                      <button
                        className="btn btn-danger"
                        disabled={!!busy}
                        onClick={() => setModal({ type: "clear", drill: false })}
                      >
                        关闭防火墙并恢复原网
                      </button>
                    </div>
                  )}
                </section>
              </>
            )}

            <section className="sec-box drill-card" style={{ marginTop: snap.firewallArmingSupported ? 10 : 0 }}>
              <div className="drill-row">
                <div>
                  <strong>断网一键排查（4 段链路定责）</strong>
                  <div className="trow-sub" style={{ marginTop: 2 }}>
                    {snap.firewallArmingSupported
                      ? "怀疑是防火墙断网还是代理节点挂了？2 秒分清防火墙、Clash 网卡、对照节点与目标节点状态（全程走 Clash 内部测速，不裸连）。"
                      : "访问突然超时或连不上？2 秒分清是本机 Clash 网卡、宽带/中转，还是单个代理节点挂了（全程走 Clash 内部只读测速，不裸连）。"}
                  </div>
                </div>
                <button
                  className="btn"
                  disabled={diagnosing}
                  onClick={() => void handleDiagnoseConnectivity()}
                >
                  {diagnosing ? (
                    <>
                      <span className="btn-spinner" aria-hidden="true" />
                      <span>排查中…</span>
                    </>
                  ) : (
                    <span>开始排查</span>
                  )}
                </button>
              </div>
              {diagnosis && (
                <div className="blame-diag-panel" style={{ marginTop: 8 }}>
                  <div className="blame-title" style={{ fontSize: 12.5 }}>{diagnosis.headline}</div>
                  <div className="blame-sub">{diagnosis.subline}</div>
                  <div className="blame-diag-list" style={{ marginTop: 4 }}>
                    {diagnosis.segments.map((s) => (
                      <div className={`blame-diag-row tone-${s.tone}`} key={s.id}>
                        <div className="blame-diag-row-top">
                          <span className="blame-diag-row-title">{s.title}</span>
                          <span className={`blame-diag-pill tone-${s.tone}`}>{s.badge}</span>
                        </div>
                        <div className="blame-diag-row-detail">{s.detail}</div>
                      </div>
                    ))}
                  </div>
                  <div className="blame-hint">{diagnosis.actionHint}</div>
                </div>
              )}
            </section>

            {!snap.firewallArmingSupported && hasLegacyFirewallArtifacts && (
              <section className="sec-box drill-card" style={{ marginTop: 10 }}>
                <div className="drill-row">
                  <div>
                    <strong>旧版防裸连残留待清理</strong>
                    <div className="trow-sub" style={{ marginTop: 2 }}>
                      检测到旧版防火墙记录或后台服务，清理并卸载后本提示会自动消失。
                    </div>
                  </div>
                  <span className={`phase-pill sp-${fwTone}`}><Lamp tone={fwTone} size={8} /> {fwLabel}</span>
                </div>
                <div className="drill-actions">
                  {(hasResidualFirewall || !!snap.staleRecords) && (
                    <button
                      className="btn btn-danger"
                      disabled={!!busy || isLocked}
                      onClick={() => setModal({ type: "clear", drill: false })}
                    >
                      清除旧版残留记录
                    </button>
                  )}
                  {serviceInstalled && (
                    <button className="btn" onClick={openServiceSettings}>
                      前往设置卸载旧版服务
                    </button>
                  )}
                </div>
                <details style={{ marginTop: 6 }}>
                  <summary className="trow-sub" style={{ cursor: "pointer" }}>如应用内清理失败，查看终端急救命令</summary>
                  {rescue}
                </details>
              </section>
            )}

            {snap.firewallArmingSupported && (
              <>
                {snap.rebindRequired && (
                  <div className="drill-actions">
                    <button className="btn btn-amber" disabled={!!busy || isScanning} onClick={() => setModal({ type: "rebind" })}>重新绑定当前 TUN</button>
                  </div>
                )}
                <details className="sec-box sec-box-muted emergency-block-section">
                  <summary>手动紧急断流</summary>
                  <p className="trow-sub">硬核锁定期间可主动执行，可能中断整台电脑的外网连接，Clash 恢复后仍需手动解除。</p>
                  <button className="btn btn-danger" data-destructive="true" disabled={!!busy || hardBlocked || !isLocked || effectiveLevel !== "hardcore"} onClick={() => setModal({ type: "hard_block" })}>紧急断流…</button>
                </details>
                {drills.map(([cmd, title, help, action], i) => {
                  const r = results[cmd];
                  const tone = r?.status === "passed" ? "green" : r?.status === "failed" || r?.status === "leaked" ? "red" : "amber";
                  return (
                    <section className="sec-box drill-card" key={cmd}>
                      <div className="drill-row">
                        <strong><span className="cnum">{i + 1}</span>{title}</strong>
                        <button className={i === 2 ? "btn btn-danger" : "btn"} disabled={!!busy}
                          onClick={() => i === 2 ? setModal({ type: "clear", drill: true }) : void runFirewall(cmd)}>
                          {busy === cmd ? "执行中…" : action}
                        </button>
                      </div>
                      <div className="trow-sub">{help}{i === 0 && !serviceRunning && (serviceInstalled ? " 服务当前不可用，请先到设置更新或修复服务。" : snap.os === "windows" ? " 按需授权时请以管理员身份启动 VaneLock。" : " 按需授权时，本次手动核验会请求管理员授权。")}</div>
                      {r && <div className={`drill-result sp-${tone}`} role="status">
                        <strong>演习结果 · {resultNames[r.status]}</strong>　{r.message}
                        {r.details.map((line, j) => <div key={j}>{line}</div>)}
                      </div>}
                    </section>
                  );
                })}
                <details className="sec-box sec-box-muted">
                  <summary>极端断网急救 · 查看终端一键恢复命令</summary>
                  {rescue}
                </details>
              </>
            )}
          </div>
        )}

        {activeTab === "settings" && (
          <div>
            <div className="page-title-row">
              <span className="page-title">
                <Icon name="settings" size={15} />
                <span>守卫目标 & 偏好设置</span>
              </span>
            </div>

            {isLocked && (
              <div className="freeze-banner">
                {watchOnly ? "持续监测中。要调整目标或策略，请先停止监测。通知和记录保留时间可随时更改。" : "锁定期间不能修改守卫目标或规则偏好。如需调整，请先点右上角「解锁」。"}
              </div>
            )}

            {!isLocked && (snap.reportStale || snap.reportExpired) && (
              <div
                className="freeze-banner"
                style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}
              >
                <span>
                  <strong>{snap.reportStale ? "体检报告已失效" : "体检报告已过期"}</strong>
                  {watchOnly ? "，请重新检测当前出口。" : "，重新检测后点右上角「锁定」即可启用。"}
                </span>
                <button className="btn" disabled={isScanning} onClick={handleScan}>
                  <Icon name="refresh" size={12} />
                  <span>{isScanning ? "检测中…" : "立即重检"}</span>
                </button>
              </div>
            )}

            {watchOnly && <WatchPreferences snap={snap} acceptSnapshot={acceptSnapshot} showToast={showToast} />}

            <div className="sec-hd">
              <span>{watchOnly ? "1. 守卫目标" : "1. 守卫目标（全关 = 纯防裸连监控）"}</span>
              {!isLocked && (
                <button className="btn" onClick={() => setAddingCustom((v) => !v)}>
                  {addingCustom ? "取消" : "+ 自定义目标"}
                </button>
              )}
            </div>
            {!watchOnly && (
              <div className="policy-legend">
                检测标准可按目标自由切换：<strong>严格住宅</strong>（本土宽带 ASN + 非机房/代理）｜<strong>干净非机房</strong>（非机房且无代理风险标记）｜<strong>地区合规</strong>（支持区 + 0 直连不漂移）｜<strong>纯路由</strong>（不回显 IP，只盯代理链）。
              </div>
            )}

            {addingCustom && !isLocked && (
              <div className="sec-box sec-box-muted">
                <div style={{ fontSize: 11.5, fontWeight: 650, color: "var(--text)", marginBottom: 6 }}>
                  添加任意出海 / 跨境 / 爬虫 / API 目标（仅填纯域名）
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6, marginBottom: 8 }}>
                  <input
                    className="input-field"
                    value={customName}
                    onChange={(e) => setCustomName(e.target.value)}
                    placeholder="名称（如 Stripe）"
                  />
                  <input
                    className="input-field"
                    value={customDomain}
                    onChange={(e) => setCustomDomain(e.target.value)}
                    placeholder="纯域名（如 api.stripe.com）"
                  />
                </div>
                <div style={{ display: "flex", justifyContent: watchOnly ? "flex-end" : "space-between", alignItems: "center", gap: 8 }}>
                  {!watchOnly && (
                    <select
                      className="select-field"
                      value={customPolicy}
                      onChange={(e) => setCustomPolicy(e.target.value as TargetPolicy)}
                    >
                      <option value="route_only">纯路由：仅核验代理链，不测 IP</option>
                    </select>
                  )}
                  <button className="btn btn-green" onClick={handleAddCustom}>
                    保存并启用
                  </button>
                </div>
              </div>
            )}

            <div className="sec-box">
              {snap.targets.map((t) => {
                const obs = report?.observations[t.id];
                const base = snap.session?.baselines[t.id];
                const drift = snap.drifted.find((d) => d.targetId === t.id);
                return (
                  <div key={t.id} className="trow">
                    <div style={{ flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 5 }}>
                        <strong>{t.name}</strong>
                        {drift ? (
                          <span className="tag tag-fail">
                            <Icon name={watchOnly ? "monitor" : "lock"} size={10.5} />
                            <span>基线 {drift.expectedDisplay} → 偏离 {drift.actualDisplay}</span>
                          </span>
                        ) : base ? (
                          <span className={`tag ${watchPending || (!isRouteOnlyTarget(t) && base.evidence === "b") ? "tag-warn" : "tag-pass"}`}>
                            <Icon name={watchOnly ? "monitor" : "lock"} size={10.5} />
                            <span>{watchOnly
                              ? (base.evidence === "b" ? "节点基准 " : "出口基准 ") + (base.maskedIp ?? base.proxyChain[0] ?? "代理链")
                              : !isRouteOnlyTarget(t) && base.evidence === "b" ? "仅锁定节点 · 尚未锁定 IP" : `已锁${isRouteOnlyTarget(t) ? "路由" : "基线"} ${base.maskedIp ?? base.proxyChain[0] ?? "代理链"}`}</span>
                          </span>
                        ) : obs ? (
                          <span className="tag tag-info">
                            {exitHeaderLabel(t, obs)}
                          </span>
                        ) : null}
                      </div>
                      <div className="trow-sub" style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 6, marginTop: 4 }}>
                        {!watchOnly && (
                          t.traceUrl ? (
                            <select
                              className="select-field select-compact"
                              disabled={isLocked}
                              aria-label={`${t.name} 检测标准`}
                              value={t.policy}
                              onChange={(e) => void handleSetTargetPolicy(t.id, e.target.value as TargetPolicy)}
                            >
                              <option value="strict_residential">严格住宅</option>
                              <option value="clean_non_hosting">干净非机房</option>
                              <option value="stable_region">地区合规</option>
                              <option value="route_only">纯路由</option>
                            </select>
                          ) : (
                            <span>纯路由守卫（不测 IP）</span>
                          )
                        )}
                        <span>{watchOnly ? t.domain : `· ${t.domain}`}</span>
                        {t.custom && !isLocked && (
                          <button
                            className="btn-link btn-link-danger"
                            onClick={() => handleRemoveCustom(t.id)}
                          >
                            删除
                          </button>
                        )}
                      </div>
                    </div>
                    <button
                      className={`sw ${t.enabled ? "on" : ""}`}
                      disabled={isLocked}
                      aria-label={`切换 ${t.name}`}
                      onClick={() => handleToggleTarget(t.id)}
                    />
                  </div>
                );
              })}
            </div>

            {!watchOnly && (
              <>
                <div className="sec-hd">2. 浏览器 WebRTC / DoH 防漏守卫（运行中自动检；勾选常驻守卫）</div>
                <div className="sec-box">
                  {!report || (report.browsers ?? []).length === 0 ? (
                    <div className="trow-sub" style={{ padding: "6px 0" }}>
                      本次未获得浏览器清单；不能据此确认没有运行中的浏览器或防漏已通过。
                    </div>
                  ) : (
                    (report.browsers ?? []).map((b) => {
                      const isGuarded = (snap.guardedBrowsers ?? []).includes(b.id);
                      return (
                        <div key={b.id} className="trow">
                          <div style={{ flex: 1 }}>
                            <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 5 }}>
                              <strong>{b.name}</strong>
                              {reportOutdated && <span className="tag tag-pending">旧结果</span>}
                              {b.runningUnknown ? <span className="tag tag-warn">运行状态未知</span> : b.running ? <span className="tag tag-info">运行中</span> : <span className="tag tag-pending">未运行</span>}
                              {!b.readable ? (
                                <span className="tag tag-pending">{b.id === "safari" ? "只读参考" : b.policyReadState === "permission_denied" ? "权限受限" : "策略读取不完整"}</span>
                              ) : b.hardened && !b.runningUnknown && !reportOutdated ? (
                                <span className="tag tag-pass">已加固</span>
                              ) : (
                                <span className="tag tag-warn">{reportOutdated ? "当前状态待复核" : b.runningUnknown ? "证据不足" : "缺防漏策略"}</span>
                              )}
                            </div>
                            <div className="trow-sub">{b.note}</div>
                          </div>
                          {b.id !== "safari" && b.id !== "unknown" ? (
                            <button
                              className={`sw ${isGuarded ? "on" : ""}`}
                              disabled={isLocked}
                              aria-label={`常驻守卫 ${b.name}`}
                              onClick={() => handleToggleBrowser(b.id)}
                            />
                          ) : (
                            <span className="trow-sub" style={{ marginTop: 0 }}>不可读</span>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
              </>
            )}

            {showFirewallSettings && (
              <>
                <div className="sec-hd">
                  {snap.firewallArmingSupported ? "3. 底层防裸连防火墙（硬核锁定时生效）" : "2. 旧版防裸连清理（清完后自动隐藏）"}
                </div>
                <section className="sec-box drill-card service-mode-card" ref={serviceCardRef} tabIndex={-1} aria-label="防裸连授权模式（服务模式）">
                  <div className="drill-row service-mode-heading">
                    <strong>{snap.firewallArmingSupported ? "防裸连授权模式（服务模式）" : "旧版防裸连记录与后台服务"}</strong>
                    <span className={`phase-pill sp-${serviceTone}`} role="status"><Lamp tone={serviceTone} size={8} />{serviceLabel}</span>
                  </div>
                  {snap.firewallArmingSupported ? (
                    <>
                      <p className="trow-sub"><strong>按需授权（默认）</strong>　不装常驻系统后台。{snap.os === "windows" ? "请以管理员身份启动 VaneLock 以操作防火墙，普通权限下只能查看有限信息。" : "锁定与解锁时按需请求管理员授权，后台持续监测 TUN 网卡身份，但不重复读取内核规则。"}</p>
                      <p className="trow-sub"><strong>服务模式（可选）</strong>　安装独立受限系统服务，只接受固定防裸连指令，不接受任意规则或命令。安装后锁定和解锁免重复授权，后台每 15 秒实时核验内核规则。解锁撤防后可一键卸载，回到按需授权。</p>
                    </>
                  ) : (
                    <p className="trow-sub">
                      持续监测仅记录和提醒，不会断开连接，无需防火墙规则或后台服务。清完旧版残留后，本节会自动隐藏。
                    </p>
                  )}
                  {serviceCardDetail && <p className={`service-mode-detail sp-${serviceTone}`}>{uninstallIssue ?? serviceCardDetail}</p>}
                  <div className="drill-actions">
                    {snap.firewallArmingSupported && service.state !== "running" && <button className="btn" disabled={!!busy || isLocked} onClick={() => void handleManageService(true)}>
                      {busy === "install_service" ? "正在处理…" : service.state === "version_mismatch" ? "更新服务模式" : service.state === "offline" ? "修复 / 重装服务" : "安装服务模式"}
                    </button>}
                    {!snap.firewallArmingSupported && (hasResidualFirewall || !!snap.staleRecords) && (
                      <button
                        className="btn btn-danger"
                        disabled={!!busy || isLocked}
                        onClick={() => setModal({ type: "clear", drill: false })}
                      >
                        {serviceInstalled && !uninstallIssue ? "第 1 步：清除旧版残留记录" : "清除旧版残留记录"}
                      </button>
                    )}
                    {serviceInstalled && !uninstallIssue && (
                      <button
                        className="btn"
                        disabled={!!busy || isLocked || hasResidualFirewall || !!snap.staleRecords}
                        onClick={() => setModal({ type: "uninstall_service" })}
                      >
                        {busy === "uninstall_service"
                          ? "正在卸载…"
                          : !snap.firewallArmingSupported
                            ? (hasResidualFirewall || !!snap.staleRecords ? "第 2 步：卸载旧版服务" : "卸载旧版服务")
                            : "卸载服务模式"}
                      </button>
                    )}
                  </div>
                  {isLocked ? (
                    <p className="trow-sub">{watchOnly ? "清理旧版残留前，请先停止监测。" : "锁定期间不可变更服务模式，请先解锁。"}{effectiveLevel === "hardcore" && rescueNotice}</p>
                  ) : uninstallIssue ? null : serviceInstalled && (hasResidualFirewall || !!snap.staleRecords) ? (
                    <p className="trow-sub">
                      {snap.firewallArmingSupported
                        ? "仍有防裸连保护或残留规则，请先关闭保护并清除规则，再卸载服务模式。可先更新或修复服务。"
                        : "请先点上方红色「第 1 步：清除旧版残留记录」，清完后「第 2 步：卸载旧版服务」会立即亮起，点击即可彻底移除旧服务（均需管理员授权）。"}
                    </p>
                  ) : serviceInstalled || snap.firewallArmingSupported ? (
                    <p className="trow-sub">{snap.firewallArmingSupported ? "安装、更新、修复或卸载服务时需要管理员授权。" : "点击上方「卸载旧版服务」即可彻底移除旧版后台服务（需要管理员授权）。"}</p>
                  ) : null}
                </section>
                {snap.firewallArmingSupported && (
                  <>
                    <div className="sec-box">
                      <div className="trow">
                        <div>
                          <strong>允许本机与当前局域网设备通信</strong>
                          <div className="trow-sub">
                            关闭 LAN 仍会拦截私网 DNS 的 53 和 853 端口。开启 LAN 时可例外放行指定公司 DNS 的 53 端口，紧急断流不保留这条例外。
                          </div>
                        </div>
                        <button
                          className={`sw ${snap.firewallPrefs.allowLan ? "on" : ""}`}
                          disabled={isLocked}
                          aria-label="允许局域网设备通信"
                          onClick={() => handleUpdatePrefs({ allowLan: !snap.firewallPrefs.allowLan })}
                        />
                      </div>

                      <div className="trow" style={{ flexDirection: "column", alignItems: "stretch", gap: 6 }}>
                        <div>
                          <strong>意外重启后的安全策略（二选一）</strong>
                          <div className="trow-sub">
                            下次武装时生效。选择维持保护后，重启也可能需要手动撤防。
                          </div>
                        </div>
                        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
                          <button
                            className={`btn ${snap.firewallPrefs.rebootPolicy === "restore_net" ? "btn-green" : ""}`}
                            disabled={isLocked}
                            onClick={() => handleUpdatePrefs({ rebootPolicy: "restore_net" })}
                          >
                            重启优先恢复联网
                          </button>
                          <button
                            className={`btn ${snap.firewallPrefs.rebootPolicy === "keep_protect" ? "btn-amber" : ""}`}
                            disabled={isLocked}
                            onClick={() => handleUpdatePrefs({ rebootPolicy: "keep_protect" })}
                          >
                            重启优先维持保护
                          </button>
                        </div>
                      </div>

                      <div className="trow" style={{ flexDirection: "column", alignItems: "stretch", gap: 6 }}>
                        <div>
                          <strong>公司内网专用 DNS（绝大多数人留空即可）</strong>
                          <div className="trow-sub">
                            仅接受私网、运营商共享或链路本地 IPv4 地址。填写后点击「保存」。
                          </div>
                        </div>
                        <div style={{ display: "flex", gap: 6 }}>
                          <input
                            className="input-field"
                            disabled={isLocked}
                            value={dnsDraft}
                            onChange={(e) => setDnsDraft(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" && !isLocked) handleUpdatePrefs({ companyDns: dnsDraft });
                            }}
                            placeholder="选填（例如 10.0.0.53）"
                          />
                          <button
                            className="btn"
                            disabled={isLocked || dnsDraft === snap.firewallPrefs.companyDns}
                            onClick={() => handleUpdatePrefs({ companyDns: dnsDraft })}
                          >
                            保存
                          </button>
                        </div>
                      </div>
                    </div>

                    <div className="sec-box sec-box-danger drill-card">
                      <strong>紧急恢复联网</strong>
                      <div>撤除 VaneLock 防线并解锁，不卸载软件、不改动 Clash 配置。macOS 首次挂载可能重载 PF 主规则，影响其他网络软件的动态规则。撤防会保留空锚点。</div>
                      <button className="btn btn-danger" disabled={!!busy} onClick={() => setModal({ type: "clear", drill: false })}>清除 VaneLock 保护及残留记录</button>
                    </div>
                  </>
                )}
              </>
            )}

            <div className="sec-hd">{watchOnly ? (showFirewallSettings ? "3. 关于、更新与开源项目" : "2. 关于、更新与开源项目") : (showFirewallSettings ? "4. 关于、更新与开源项目" : "3. 关于、更新与开源项目")}</div>
            <div className="sec-box drill-card">
              <div className="drill-row">
                <div>
                  <strong style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                    <Icon name="github" size={14} />
                    <span>VaneLock {updateSnap ? `v${updateSnap.currentVersion}` : APP_VERSION}</span>
                  </strong>
                  <div className="trow-sub" style={{ marginTop: 2 }}>
                    更新源：GitHub Releases（SHA-256 强制校验）
                  </div>
                </div>
                {updateSnap && (
                  <span
                    className={`phase-pill ${
                      updateSnap.phase === "available" || updateSnap.phase === "downloaded" || updateSnap.phase === "up_to_date"
                        ? "sp-green"
                        : updateSnap.phase === "error"
                          ? "sp-red"
                          : updateSnap.phase === "downloading" || updateSnap.phase === "checking" || updateSnap.phase === "installing"
                            ? "sp-scan"
                            : "sp-gray"
                    }`}
                  >
                    {updateSnap.phase === "checking"
                      ? "检查中…"
                      : updateSnap.phase === "up_to_date"
                        ? "已是最新"
                        : updateSnap.phase === "available"
                          ? `新版本 v${updateSnap.release?.version ?? ""}`
                          : updateSnap.phase === "downloading"
                            ? "下载中…"
                            : updateSnap.phase === "downloaded"
                              ? "已校验就绪"
                              : updateSnap.phase === "installing"
                                ? "安装中…"
                                : updateSnap.phase === "error"
                                  ? "检查异常"
                                  : "未检查"}
                  </span>
                )}
              </div>

              {updateSnap?.message && (
                <div className="trow-sub">{updateSnap.message}</div>
              )}

              {updateSnap?.phase === "downloading" && (
                <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  <div className="update-progress-track">
                    <div
                      className="update-progress-fill"
                      style={{
                        width: `${
                          updateSnap.totalBytes > 0
                            ? Math.min(100, Math.round((updateSnap.downloadedBytes / updateSnap.totalBytes) * 100))
                            : 10
                        }%`,
                      }}
                    />
                  </div>
                  <div className="trow-sub">
                    {formatBytes(updateSnap.downloadedBytes)} / {formatBytes(updateSnap.totalBytes)}
                    {updateSnap.totalBytes > 0
                      ? ` (${Math.min(100, Math.round((updateSnap.downloadedBytes / updateSnap.totalBytes) * 100))}%)`
                      : ""}
                  </div>
                </div>
              )}

              {updateSnap?.release && updateSnap.release.notes.length > 0 && (
                <ul className="update-notes">
                  {updateSnap.release.notes.map((line, idx) => (
                    <li key={idx}>{line}</li>
                  ))}
                </ul>
              )}

              {updateSnap?.phase === "downloaded" && updateBlockReason && (
                <div className="trow-sub" style={{ color: "var(--amber-text)" }}>
                  {updateBlockReason}
                </div>
              )}

              <div className="drill-actions">
                {(!updateSnap ||
                  updateSnap.phase === "idle" ||
                  updateSnap.phase === "up_to_date" ||
                  updateSnap.phase === "error" ||
                  updateSnap.phase === "checking") && (
                  <button
                    className="btn btn-green"
                    disabled={updateSnap?.phase === "checking"}
                    onClick={() => void handleCheckUpdates()}
                  >
                    <Icon name="refresh" size={13} />
                    <span>{updateSnap?.phase === "checking" ? "正在检查…" : "检查更新"}</span>
                  </button>
                )}

                {updateSnap?.phase === "available" && updateSnap.release && (
                  <button
                    className="btn btn-green"
                    onClick={() => void handleDownloadUpdate()}
                  >
                    <Icon name="download" size={13} />
                    <span>下载 v{updateSnap.release.version} ({formatBytes(updateSnap.release.sizeBytes)})</span>
                  </button>
                )}

                {updateSnap?.phase === "downloaded" && updateBlockedByFirewallOnly && (
                  <button
                    className="btn btn-danger"
                    disabled={!!busy}
                    onClick={() => setModal({ type: "clear", drill: false })}
                  >
                    {watchOnly ? "清理旧版规则" : "关闭防火墙"}
                  </button>
                )}

                {updateSnap?.phase === "downloaded" && updateSnap.release && (
                  <button
                    className="btn btn-green"
                    disabled={updateBlockedByLock}
                    onClick={() => void handleInstallUpdate()}
                  >
                    <Icon name="download" size={13} />
                    <span>立即安装并重启</span>
                  </button>
                )}

                {updateSnap?.release && (
                  <button
                    className="btn"
                    onClick={() => {
                      void invoke("open_external_url", { url: updateSnap.release!.releasePageUrl }).catch((e) =>
                        showToast(`无法打开浏览器：${String(e)}`)
                      );
                    }}
                  >
                    <Icon name="externalLink" size={13} />
                    <span>发布说明</span>
                  </button>
                )}
              </div>

              <div
                style={{
                  fontFamily: "var(--mono)",
                  fontSize: 11.5,
                  color: "var(--text-secondary)",
                  background: "var(--bg)",
                  border: "1px solid var(--border)",
                  borderRadius: 7,
                  padding: "7px 10px",
                  wordBreak: "break-all",
                }}
              >
                {GITHUB_REPO_URL}
              </div>
              <div className="drill-actions">
                <button
                  className="btn"
                  onClick={() => {
                    void invoke("open_external_url", { url: GITHUB_REPO_URL }).catch((e) =>
                      showToast(`无法打开浏览器：${String(e)}`)
                    );
                  }}
                >
                  <Icon name="externalLink" size={13} />
                  <span>打开 GitHub</span>
                </button>
                <button
                  className="btn"
                  onClick={() => {
                    void navigator.clipboard?.writeText(GITHUB_REPO_URL).then(
                      () => showToast("已复制 GitHub 仓库地址"),
                      () => showToast(`复制失败，请手动复制：${GITHUB_REPO_URL}`)
                    );
                  }}
                >
                  <Icon name="clipboard" size={13} />
                  <span>复制地址</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Unified 4-Tab Ceramic Bottom Dock */}
      <div className="bottom-dock">
        <button
          className={`dock-tab ${activeTab === "home" || (watchOnly && activeTab === "drills") ? "active" : ""}`}
          onClick={() => {
            setActiveTab("home");
            setShowResultsDetail(false);
            setFocusDial(false);
          }}
        >
          <Icon name="compass" size={17} />
          <span>监控</span>
        </button>
        {watchOnly && (
          <button className={`dock-tab ${activeTab === "history" ? "active" : ""}`} onClick={() => setActiveTab("history")}>
            <Icon name="clock" size={17} />
            <span>记录</span>
            {snap.unreadCount > 0 && (
              <span className="history-badge" aria-label={snap.unreadCount + " 条未读"}>
                {snap.unreadCount > 99 ? "99+" : snap.unreadCount}
              </span>
            )}
          </button>
        )}
        <button className={`dock-tab ${activeTab === "verify" ? "active" : ""}`} onClick={() => setActiveTab("verify")}>
          <Icon name="search" size={17} />
          <span>IP 画像</span>
        </button>
        {!watchOnly && (
          <button className={`dock-tab ${activeTab === "drills" ? "active" : ""}`} onClick={() => setActiveTab("drills")}>
            <Icon name="flask" size={17} />
            <span>演练</span>
          </button>
        )}
        <button className={`dock-tab ${activeTab === "settings" ? "active" : ""}`} onClick={() => setActiveTab("settings")}>
          <Icon name="settings" size={17} />
          <span>设置</span>
        </button>
      </div>

      {modal && (
        <div className="modal-mask" onClick={() => setModal(null)}>
          <div className="modal-box" ref={modalRef} role="dialog" aria-modal="true" aria-label="操作确认" tabIndex={-1} onClick={(e) => e.stopPropagation()} onKeyDown={(e) => { if (e.key === "Escape") setModal(null); }}>
            {modal.type === "uninstall_service" && (
              <>
                <div className="modal-title">{snap.firewallArmingSupported ? "卸载服务模式？" : "卸载旧版后台服务？"}</div>
                <div className="modal-body">
                  {snap.firewallArmingSupported ? (
                    <>
                      卸载后恢复「按需授权（默认）」，不再有常驻系统服务与每 15 秒内核规则核验。
                      <p>{snap.os === "windows" ? "此后请以管理员身份启动 VaneLock，普通权限下只能查看有限信息。" : "此后锁定与解锁时会按需请求管理员授权。后台持续监测 TUN 网卡身份，但不重复读取内核规则。"}</p>
                    </>
                  ) : (
                    <>
                      卸载后将彻底移除旧版常驻系统服务，释放后台进程。
                      <p>持续监测只记录和提醒，不会断开连接，也无需安装后台服务。</p>
                    </>
                  )}
                </div>
                <div className="modal-actions">
                  <button className="btn" onClick={() => setModal(null)}>取消</button>
                  <button className="btn" disabled={!!busy || isLocked || hasResidualFirewall || !!snap.staleRecords} onClick={() => void handleManageService(false)}>
                    {snap.firewallArmingSupported ? "确认卸载并恢复按需授权" : "确认卸载旧版服务"}
                  </button>
                </div>
              </>
            )}
            {modal.type === "rebind" && (
              <>
                <div className="modal-title modal-title-amber">重新绑定当前 Clash TUN？</div>
                <div className="modal-body">{snap.firewallDetail}<p>{serviceRunning ? "这一步由服务更新保护规则。" : serviceInstalled ? "服务当前不可用，请先更新或修复服务，再重新绑定。" : snap.os === "windows" ? "请以管理员身份启动 VaneLock 后更新保护规则。" : "这一步会请求管理员授权，更新保护规则。"}更新失败时保留已有防线，完成后请重新检测出口。</p></div>
                <div className="modal-actions">
                  <button className="btn" onClick={() => setModal(null)}>取消</button>
                  <button className="btn btn-amber" disabled={!!busy} onClick={() => void runFirewall("rebind_firewall")}>确认重新绑定</button>
                </div>
              </>
            )}
            {modal.type === "hard_block" && (
              <>
                <div className="modal-title modal-title-red">确认执行整机紧急断流？</div>
                <div className="modal-body">此操作可能中断 Clash 和其他软件的外网连接。网络恢复后也不会自动解除。需要恢复联网时，请点击「清除防火墙」或使用离线急救命令。</div>
                <div className="modal-actions">
                  <button className="btn" onClick={() => setModal(null)}>取消</button>
                  <button className="btn btn-danger" data-destructive="true" disabled={!!busy} onClick={() => void runFirewall("emergency_hard_block")}>确认紧急断流</button>
                </div>
              </>
            )}
            {modal.type === "manual_recover" && (
              <>
                <div className="modal-title modal-title-amber"><Icon name="alertTriangle" size={16} />收起历史偏离提醒，恢复绿灯？</div>
                <div className="modal-body">确认你已查看并处理刚才的异常记录。本次操作<strong>不会解锁、不会断网、也不会重装防火墙</strong>，只是把黄灯提醒收起来继续保持当前锁定。<p className="trow-sub">绑定报告 #{modal.probeId} · 事件版本 #{modal.incidentRevision}；如有新偏离会再次提醒。</p>{snap.manualRecoveryBlockedReason && <p>{snap.manualRecoveryBlockedReason}</p>}</div>
                {(report?.epoch.probeId !== modal.probeId || snap.incidentRevision !== modal.incidentRevision) && <p className="trow-sub">报告或事件已更新，请关闭此窗口后重新确认。</p>}
                <div className="modal-actions">
                  <button className="btn" disabled={!!busy} onClick={() => setModal(null)}>取消</button>
                  <button className="btn btn-amber" disabled={!!busy || isScanning || !!snap.manualRecoveryBlockedReason || report?.epoch.probeId !== modal.probeId || snap.incidentRevision !== modal.incidentRevision || snap.sessionState !== "awaiting_manual_recover"} onClick={handleConfirmManualRecover}>
                    {busy === "manual_recover" ? <><span className="btn-spinner" aria-hidden="true" /><span>恢复中…</span></> : "已知晓，恢复绿灯"}
                  </button>
                </div>
              </>
            )}
            {modal.type === "force_lock" && (
              <>
                <div className="modal-title modal-title-amber">
                  <Icon name="alertTriangle" size={16} />
                  <span>存在 {modal.warnCount} 项策略告警，{watchOnly ? "仍要开始监测？" : "确认带告警锁定？"}</span>
                </div>
                <div className="modal-body">
                  {!watchOnly && <>{snap.phaseNotice}<br /></>}
                  {ipDegradedToNode && <p>{watchOnly
                    ? "部分目标仅监测节点。后续实测 IP 不会自动加入基准，需要停止监测并重检。"
                    : "仅锁定节点，尚未锁定 IP。IP 回显恢复后也不会自动建立 IP 基线，需要解锁后重新检测并确认。"}</p>}
                  {watchOnly ? "开始后将按当前出口持续监测，仅记录提醒，不会断开连接。" : "带告警锁定后，圆盘与托盘会保持黄色提醒直到告警消除。"}
                  本次确认绑定当前体检报告 #{modal.probeId}，若后台产出新报告将自动要求重新确认。
                </div>
                <div className="modal-actions">
                  <button className="btn" disabled={!!busy} onClick={() => setModal(null)}>
                    取消
                  </button>
                  <button className="btn btn-amber" disabled={!!busy} onClick={handleConfirmForceLock}>
                    {busy === "force_lock" ? (
                      <>
                        <span className="btn-spinner" aria-hidden="true" />
                        <span>{watchOnly ? "开始监测中…" : "锁定中…"}</span>
                      </>
                    ) : (
                      <>
                        <Icon name="alertTriangle" size={13} />
                        <span>{watchOnly ? "仍要开始监测" : "带告警锁定"}</span>
                      </>
                    )}
                  </button>
                </div>
              </>
            )}

            {modal.type === "unlock" && watchOnly && (
              <>
                <div className="modal-title"><Icon name="stop" size={16} />停止监测？</div>
                <div className="modal-body">
                  本次基准将结束，历史记录会保留。下次开始监测时，将重新核验出口并建立新基准。
                </div>
                <div className="modal-actions">
                  <button className="btn" disabled={!!busy} onClick={() => setModal(null)}>继续监测</button>
                  <button className="btn btn-danger" data-destructive="true" disabled={!!busy} onClick={handleConfirmUnlock}>
                    {busy === "unlock_session" ? "停止中…" : "停止监测"}
                  </button>
                </div>
              </>
            )}
            {modal.type === "unlock" && !watchOnly && (
              <>
                <div className="modal-title">
                  <Icon name="unlock" size={16} />
                  <span>确认解锁当前监控会话？</span>
                </div>
                <div className="modal-body">
                  {effectiveLevel === "hardcore" && rescueNotice && <p>{rescueNotice}</p>}
                  {effectiveLevel === "hardcore" && (
                    <p style={{ marginTop: 0, marginBottom: 8 }}>
                      解锁会同时关闭系统防裸连防火墙（不会改动 Clash，Clash 正常开着时仍照常走代理）。关闭后不再有意外断线兜底，如稍后要关/重启 Clash 或切节点，请先退出敏感应用。
                    </p>
                  )}
                  {modal.refreshError || snap.processScanError ? (
                    <>
                      后台进程实时复查受限（{modal.refreshError ?? snap.processScanError}），无法确认目标桌面端是否仍在运行；若计划切换出口 IP，请先手动彻底退出对应客户端。
                    </>
                  ) : snap.runningProcesses.length > 0 ? (
                    <>
                      刚刚实时扫描到以下受监控进程仍在后台运行：
                      <strong>{snap.runningProcesses.map((p) => `${p.name} (PID ${p.pid})`).join("、")}</strong>。
                      如解锁是为了切换出口 IP，建议先彻底退出对应客户端再操作。
                    </>
                  ) : (
                    "刚刚实时扫描后台未检测到活跃的目标桌面端/CLI 进程，解锁后设置页将恢复可编辑。"
                  )}
                </div>
                <div className="modal-actions">
                  <button className="btn" disabled={!!busy} onClick={() => setModal(null)}>
                    取消
                  </button>
                  <button
                    className={`btn ${modal.refreshError || snap.processScanError || snap.runningProcesses.length > 0 ? "btn-danger" : "btn-green"}`}
                    data-destructive="true"
                    disabled={!!busy}
                    onClick={handleConfirmUnlock}
                  >
                    {busy === "unlock_session" ? (
                      <>
                        <span className="btn-spinner" aria-hidden="true" />
                        <span>解锁中…</span>
                      </>
                    ) : (
                      <>
                        <Icon name="unlock" size={13} />
                        <span>{effectiveLevel === "hardcore" && rescueNotice ? "授权撤防并解锁" : "确认解锁"}</span>
                      </>
                    )}
                  </button>
                </div>
              </>
            )}

            {modal.type === "clear" && watchOnly && (
              <>
                <div className="modal-title modal-title-red">清除旧版防火墙残留？</div>
                <div className="modal-body">
                  {rescueNotice && <p>{rescueNotice}</p>}
                  清理旧版防火墙规则和保护记录可能需要管理员授权。不会改动 Clash 配置或删除监测记录。清理后请复核网络连接。
                  {isLocked && <p>请先停止监测，再清理旧版残留。</p>}
                </div>
                <div className="modal-actions">
                  <button className="btn" onClick={() => setModal(null)}>取消</button>
                  <button className="btn btn-danger" disabled={!!busy || isLocked} onClick={() => void runFirewall("emergency_clear_firewall")}>确认清理</button>
                </div>
              </>
            )}
            {modal.type === "clear" && !watchOnly && (
              <>
                <div className="modal-title modal-title-red">
                  {isLocked ? "确认关闭防裸连防火墙并解锁？" : "确认关闭防裸连防火墙？"}
                </div>
                <div className="modal-body">
                  {rescueNotice && <p>{rescueNotice}</p>}
                  <p style={{ marginTop: 0, marginBottom: 8 }}>
                    清除 VaneLock 保护并解除锁定，<strong>不会改动 Clash 配置</strong>。撤防后请自行确认 Clash 的 TUN 和分流规则，当前出口是否安全仍需复核。
                  </p>
                  <p style={{ marginTop: 0, marginBottom: 0 }}>
                    <strong>注意：</strong>关闭后相当于解开安全带——万一后续 Clash 断开、崩溃或重启，系统不会再帮你自动断网兜底。如果接下来要关 Clash 或换节点，请先退出 Claude 等敏感应用。
                  </p>
                </div>
                <div className="modal-actions">
                  <button className="btn" onClick={() => setModal(null)}>取消</button>
                  <button className="btn btn-danger" onClick={() => void runFirewall(modal.drill ? "run_drill_disarm_verify" : "emergency_clear_firewall")}>确认关闭保护</button>
                </div>
              </>
            )}

            {modal.type === "offline_rescue" && (
              <>
                <div className="modal-title modal-title-red">
                  <Icon name="lifebuoy" size={16} />
                  <span>本地排查与恢复步骤（无需联网）</span>
                </div>
                <div className="modal-body">
                  1. <strong>恢复原出口监测</strong>　打开 Clash Verge，确认虚拟网卡（TUN）已开启且策略组切回原节点，再回到 VaneLock 重检。
                  <br />
                  2. <strong>恢复联网</strong>　如果应用内撤防失败，请使用离线命令。
                  {rescue}
                </div>
                <div className="modal-actions">
                  <button className="btn" onClick={() => setModal(null)}>
                    知道了
                  </button>
                  <button className="btn btn-danger" onClick={() => setModal({ type: "clear", drill: false })}>
                    <Icon name="unlock" size={13} />
                    <span>清除规则</span>
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {toastMsg && <div className="toast">{toastMsg}</div>}
    </div>
  );
}

function CheckRow({ item }: { item: CheckItem }) {
  const isUnmeasured =
    item.status === "info" &&
    (item.badge.includes("未测") ||
      item.badge.includes("暂无流量") ||
      item.badge.includes("证据不足"));
  return (
    <div className="chk-row">
      <div className="chk-top">
        <div>
          <span className="cnum">{item.number}</span>
          <strong>{item.title}</strong>
        </div>
        <span className={`tag ${isUnmeasured ? "tag-unmeasured" : `tag-${item.status}`}`}>
          {item.badge}
        </span>
      </div>
      <div className="chk-sub">{item.detail}</div>
    </div>
  );
}
