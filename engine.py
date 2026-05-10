"""
engine.py — 통합 취약점 스캔 엔진 (ProgressReporter 연동)
"""
from __future__ import annotations

import concurrent.futures
import logging
import os
import threading
from typing import Optional, Callable
from urllib.parse import quote

import requests
import yaml

from models import ScanTarget, Finding

logger = logging.getLogger("ScanEngine")


class ScanEngine:
    """YAML 템플릿 기반 멀티스레드 취약점 스캔 엔진"""

    def __init__(self, template_dir: str = "templates", max_workers: int = 5):
        self.template_dir = template_dir
        self.max_workers  = max_workers
        self.session      = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (compatible; VulnScanner/2.0)",
        })
        self.templates = self.load_templates()
        self.findings:  list[Finding] = []

        # ── 진행도 추적 ──────────────────────────────────
        self._lock        = threading.Lock()
        self._total       = 0
        self._done        = 0
        self._current     = ""          # 현재 스캔 중인 항목 설명
        self._on_progress: Callable | None = None  # 외부 콜백

    # ── 진행도 콜백 등록 ─────────────────────────────────

    def set_progress_callback(self, callback: Callable[[int, int, str], None]) -> None:
        """
        진행도 업데이트 시 호출할 콜백 등록.
        callback(done, total, current_desc)
        """
        self._on_progress = callback

    def get_progress(self) -> dict:
        """현재 진행도 반환 (Flask /status 에서 호출)"""
        with self._lock:
            pct = int(self._done / self._total * 100) if self._total else 0
            return {
                "done":    self._done,
                "total":   self._total,
                "percent": pct,
                "current": self._current,
            }

    # ── 템플릿 로드 ──────────────────────────────────────

    def load_templates(self) -> list[dict]:
        templates: list[dict] = []
        if not os.path.exists(self.template_dir):
            logger.warning("'%s' 폴더가 없습니다.", self.template_dir)
            return templates

        for root, _, files in os.walk(self.template_dir):
            for fname in files:
                if not (fname.endswith(".yaml") or fname.endswith(".yml")):
                    continue
                fpath = os.path.join(root, fname)
                try:
                    with open(fpath, encoding="utf-8") as f:
                        tpl = yaml.safe_load(f)
                        if tpl:
                            templates.append(tpl)
                except Exception as e:
                    logger.warning("%s 로드 실패: %s", fname, e)

        logger.info("템플릿 %d개 로드 완료", len(templates))
        return templates

    # ── 스캔 실행 ────────────────────────────────────────

    def run_scan(self, targets: list[ScanTarget]) -> list[Finding]:
        self.findings = []
        with self._lock:
            self._total   = len(targets) * len(self.templates)
            self._done    = 0
            self._current = "스캔 준비 중..."

        logger.info(
            "스캔 시작 — 타겟 %d × 템플릿 %d = 최대 %d회 검사",
            len(targets), len(self.templates), self._total,
        )

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as exe:
            futures = [
                exe.submit(self._check, target, tpl)
                for target in targets
                for tpl in self.templates
            ]
            concurrent.futures.wait(futures)

        with self._lock:
            self._current = "스캔 완료"

        logger.info("스캔 완료 — 취약점 %d건 발견", len(self.findings))
        return self.findings

    # ── 단일 (타겟, 템플릿) 검사 ─────────────────────────

    def _check(self, target: ScanTarget, template: dict) -> None:
        info      = template.get("info", {})
        vuln_name = info.get("name", "Unknown")
        severity  = info.get("severity", "medium")
        defn      = template.get("definition", {})
        payloads  = template.get("payloads", [])
        matchers  = template.get("matchers", [])
        condition = template.get("matchers-condition", "or").lower()

        allowed_methods   = [m.upper() for m in defn.get("method", [])]
        allowed_positions = defn.get("position", [])

        # 진행도 업데이트
        desc = f"{vuln_name[:16]} › {target.name[:16]}"
        with self._lock:
            self._done    += 1
            self._current  = desc
        if self._on_progress:
            self._on_progress(self._done, self._total, desc)

        if allowed_methods and target.method.upper() not in allowed_methods:
            return
        if allowed_positions and target.position not in allowed_positions:
            return

        for payload in payloads:
            try:
                resp    = self._send_attack(target, payload)
                evidence = self.verify(resp, matchers, condition)
                if evidence:
                    finding = Finding(
                        vulnerability=vuln_name,
                        severity=severity,
                        position=target.position,
                        url=target.url,
                        method=target.method,
                        inject_param=target.name,
                        payload=payload,
                        evidence=evidence,
                        found_on=target.found_on,
                    )
                    self.findings.append(finding)
                    logger.warning(
                        "🚨 [%s] %s — %s %s (param=%s)",
                        severity.upper(), vuln_name,
                        target.method, target.url, target.name,
                    )
                    return
            except requests.exceptions.RequestException:
                pass

    # ── 위치별 공격 전송 ─────────────────────────────────

    def _send_attack(self, target: ScanTarget, payload: str) -> requests.Response:
        pos    = target.position
        url    = target.url
        name   = target.name
        method = target.method.upper()

        if pos == "query" or (pos == "form_field" and method == "GET"):
            data = dict(target.base_data)
            data[name] = payload
            return self.session.get(url, params=data, timeout=10)

        if pos == "body" or (pos == "form_field" and method == "POST"):
            data = dict(target.base_data)
            data[name] = payload
            return self.session.post(url, data=data, timeout=10)

        if pos == "cookie":
            return self.session.request(method=method, url=url,
                                        cookies={name: payload}, timeout=10)
        if pos == "header":
            return self.session.request(method=method, url=url,
                                        headers={name: payload}, timeout=10)
        if pos == "path":
            full_url = url.replace("{{PAYLOAD}}", quote(payload))
            return self.session.request(method=method, url=full_url, timeout=10)

        raise ValueError(f"지원하지 않는 position: {pos}")

    # ── 매처 검증 ────────────────────────────────────────

    def verify(self, response: requests.Response,
               matchers: list[dict], condition: str = "or") -> Optional[str]:
        results: list[Optional[str]] = []

        for m in matchers:
            m_type = m.get("type")
            if m_type == "word":
                body_lower = response.text.lower()
                matched = next(
                    (w for w in m.get("words", []) if w.lower() in body_lower), None)
                results.append(matched)
            elif m_type == "status":
                if response.status_code in m.get("status", []):
                    results.append(f"status-{response.status_code}")
                else:
                    results.append(None)
            elif m_type == "time":
                delay = m.get("delay", 5)
                if response.elapsed.total_seconds() >= delay:
                    results.append(f"time-delay≥{delay}s")
                else:
                    results.append(None)

        if not results:
            return None
        if condition == "and":
            return None if any(r is None for r in results) else results[0]
        return next((r for r in results if r is not None), None)
