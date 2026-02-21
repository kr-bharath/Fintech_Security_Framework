"""
utils/db_handler.py
SQLite database handler for storing vulnerability findings
"""

import sqlite3
import os
import json
from datetime import datetime
from typing import Dict, List, Any
from utils.logger import get_logger
from utils.config_loader import get_config

logger = get_logger(__name__)


class FindingsDB:
    """Database handler for security testing findings"""

    def __init__(self):
        config = get_config()
        # Ensure path is absolute from project root so different CWDs don't create multiple databases
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        raw_path = config["storage"]["database_path"]
        self.db_path = os.path.join(project_root, raw_path) if not os.path.isabs(raw_path) else raw_path
        
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_database()

    def _init_database(self):
        """Initialize database schema"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Test runs table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS test_runs (
                run_id TEXT PRIMARY KEY,
                target_app TEXT,
                started_at TIMESTAMP,
                ended_at TIMESTAMP
            )
        """
        )

        # Vulnerabilities table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                endpoint TEXT,
                method TEXT,
                field TEXT,
                payload TEXT,
                vuln_type TEXT,
                severity TEXT,
                status_code INTEGER,
                response_body TEXT,
                notes TEXT,
                FOREIGN KEY (run_id) REFERENCES test_runs(run_id)
            )
        """
        )

        # Anomalies table (Phase 4)
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS anomalies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                endpoint TEXT,
                payload TEXT,
                anomaly_score REAL,
                status_code INTEGER,
                response_time REAL,
                response_body TEXT,
                feature_vector TEXT,
                FOREIGN KEY (run_id) REFERENCES test_runs(run_id)
            )
        """
        )

        conn.commit()
        conn.close()

    def start_run(self, target_app: str = "fake_bank") -> str:
        """Start a new test run"""
        run_id = f"run_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{os.urandom(3).hex()}"

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO test_runs (run_id, target_app, started_at) VALUES (?, ?, ?)",
            (run_id, target_app, datetime.now()),
        )
        conn.commit()
        conn.close()

        logger.info(f"Started test run: {run_id}")
        return run_id

    def end_run(self, run_id: str):
        """Mark test run as ended"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("UPDATE test_runs SET ended_at = ? WHERE run_id = ?", (datetime.now(), run_id))
        conn.commit()
        conn.close()

    def save_vulnerability(self, vuln_data: Dict[str, Any]):
        """Save vulnerability finding to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO vulnerabilities
            (run_id, endpoint, method, field, payload, vuln_type, severity,
             status_code, response_body, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                vuln_data.get("run_id"),
                vuln_data.get("endpoint"),
                vuln_data.get("method"),
                vuln_data.get("field"),
                vuln_data.get("payload"),
                vuln_data.get("vuln_type"),
                vuln_data.get("severity"),
                vuln_data.get("status_code"),
                json.dumps(vuln_data.get("response_body")),
                vuln_data.get("notes", ""),
            ),
        )

        conn.commit()
        conn.close()

        logger.warning(
            f"VULNERABILITY LOGGED: {vuln_data.get('vuln_type')} "
            f"[{vuln_data.get('severity')}] on {vuln_data.get('endpoint')}"
        )

    def save_anomaly(self, anomaly_data: Dict[str, Any]):
        """Save ML anomaly detection finding"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO anomalies
            (run_id, endpoint, payload, anomaly_score, status_code,
             response_time, response_body, feature_vector)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                anomaly_data.get("run_id"),
                anomaly_data.get("endpoint"),
                anomaly_data.get("payload"),
                anomaly_data.get("anomaly_score"),
                anomaly_data.get("status_code"),
                anomaly_data.get("response_time"),
                json.dumps(anomaly_data.get("response_body")),
                json.dumps(anomaly_data.get("feature_vector", [])),
            ),
        )

        conn.commit()
        conn.close()

    def get_all_vulnerabilities(self, run_id: str) -> List[Dict]:
        """Get all vulnerabilities for a run"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM vulnerabilities WHERE run_id = ? ORDER BY timestamp DESC", (run_id,))

        results = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return results

    def get_summary(self, run_id: str) -> Dict[str, Any]:
        """Get summary statistics for a run"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        # Get run info
        cursor.execute("SELECT * FROM test_runs WHERE run_id = ?", (run_id,))
        run_info = dict(cursor.fetchone() or {})

        # Count vulnerabilities
        cursor.execute("SELECT COUNT(*) as count FROM vulnerabilities WHERE run_id = ?", (run_id,))
        vulns_count = cursor.fetchone()["count"]

        # Count anomalies
        cursor.execute("SELECT COUNT(*) as count FROM anomalies WHERE run_id = ?", (run_id,))
        anomalies_count = cursor.fetchone()["count"]

        conn.close()

        return {**run_info, "vulns_found": vulns_count, "anomalies_found": anomalies_count}
