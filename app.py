"""
app.py — 웹 스캐너 Flask 백엔드

API:
  GET  /              홈 페이지
  POST /scan          스캔 시작 → job_id 반환
  GET  /status/<id>   진행도 조회
  GET  /result/<id>   완료된 결과 조회
"""
from __future__ import annotations

import asyncio
import os
import sys
import threading
import uuid
from datetime import datetime

from flask import Flask, jsonify, render_template, request

# 스캐너 모듈 경로 추가 (같은 폴더에 있다고 가정)
sys.path.insert(0, os.path.dirname(__file__))

from pipeline import VulnScanPipeline, _create_default_templates

app = Flask(__name__, template_folder="web_templates")

# ── 작업 저장소 (메모리) ──────────────────────────────────
# { job_id: { status, progress, current, result, error } }
JOBS: dict[str, dict] = {}


# ── 홈 페이지 ────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


# ── 스캔 시작 ────────────────────────────────────────────

@app.route("/scan", methods=["POST"])
def start_scan():
    data = request.get_json()
    if not data or not data.get("url"):
        return jsonify({"error": "URL이 필요합니다"}), 400

    target_url = data["url"].strip()
    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url

    max_depth = int(data.get("max_depth", 2))
    max_pages = int(data.get("max_pages", 30))

    job_id = str(uuid.uuid4())[:8]
    JOBS[job_id] = {
        "status":   "running",
        "percent":  0,
        "current":  "크롤링 중...",
        "result":   None,
        "error":    None,
        "started":  datetime.now().isoformat(),
    }

    # 백그라운드 스레드로 스캔 실행
    t = threading.Thread(
        target=_run_scan,
        args=(job_id, target_url, max_depth, max_pages),
        daemon=True,
    )
    t.start()

    return jsonify({"job_id": job_id})


def _run_scan(job_id: str, url: str, max_depth: int, max_pages: int) -> None:
    """백그라운드에서 파이프라인 실행"""
    try:
        _create_default_templates("templates")

        pipeline = VulnScanPipeline(
            target_url=url,
            template_dir="templates",
            max_depth=max_depth,
            max_pages=max_pages,
            crawl_concurrency=3,
            scan_workers=5,
            request_delay=0.3,
            output_json=f"reports/{job_id}/scan_report.json",
        )

        # 진행도 콜백 등록
        def on_progress(done, total, current):
            pct = int(done / total * 100) if total else 0
            JOBS[job_id]["percent"] = pct
            JOBS[job_id]["current"] = current

        pipeline.engine.set_progress_callback(on_progress)

        # 크롤링 단계 표시
        JOBS[job_id]["current"] = "크롤링 중..."

        findings = pipeline.run()

        # 결과 저장
        JOBS[job_id]["status"]  = "done"
        JOBS[job_id]["percent"] = 100
        JOBS[job_id]["current"] = "완료"
        JOBS[job_id]["result"]  = {
            "total": len(findings),
            "findings": [
                {
                    "vulnerability": f.vulnerability,
                    "severity":      f.severity,
                    "position":      f.position,
                    "url":           f.url,
                    "method":        f.method,
                    "inject_param":  f.inject_param,
                    "payload":       f.payload,
                    "evidence":      f.evidence,
                    "found_on":      f.found_on,
                }
                for f in findings
            ],
        }

    except Exception as e:
        JOBS[job_id]["status"] = "error"
        JOBS[job_id]["error"]  = str(e)


# ── 진행도 조회 ──────────────────────────────────────────

@app.route("/status/<job_id>")
def get_status(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        return jsonify({"error": "존재하지 않는 작업"}), 404
    return jsonify({
        "status":  job["status"],
        "percent": job["percent"],
        "current": job["current"],
        "error":   job["error"],
    })


# ── 결과 조회 ────────────────────────────────────────────

@app.route("/result/<job_id>")
def get_result(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        return jsonify({"error": "존재하지 않는 작업"}), 404
    if job["status"] != "done":
        return jsonify({"error": "아직 완료되지 않은 작업"}), 202
    return jsonify(job["result"])


@app.route("/report/<job_id>")
def report_page(job_id: str):
    job = JOBS.get(job_id)
    if not job or job["status"] != "done":
        return "결과를 찾을 수 없습니다.", 404

    # JSON 파일에서 핑거프린트 정보 포함한 전체 데이터 로드
    json_path = f"reports/{job_id}/scan_report.json"
    if os.path.exists(json_path):
        import json
        with open(json_path, encoding="utf-8") as f:
            data = json.load(f)
    else:
        data = job["result"]

    return render_template("report.html", data=data)


if __name__ == "__main__":
    app.run(debug=True, port=8080)
