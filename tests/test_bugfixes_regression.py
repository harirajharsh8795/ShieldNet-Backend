"""Regression tests covering major fixes across schema adaptation, OOD, XAI, imputation, and checkpoints."""

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import joblib
import numpy as np
import pandas as pd
import torch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.explainability.feature_attribution import DualEngineExplainer
from src.explainability.mitre_kg import SymbolicMitreReasoner
from src.features.ood_detector import OODDetector
from src.features.pcap_imputer import DynamicPCAPImputer
from src.features.scaler_guard import FrozenReferenceScalerGuard
from src.features.schema import get_numeric_feature_names
from src.features.schema_adapter import CrossDatasetSchemaAdapter
from src.ingestion.pcap_stream_extractor import UniversalPCAPExtractor
from src.world_model.model import WorldModel


def test_ctu13_schema_adapter_handles_list_targets():
    adapter = CrossDatasetSchemaAdapter()
    df = pd.DataFrame({
        "Dur": [12.5, 0.4],
        "TotPkts": [10, 2],
        "TotBytes": [1200, 128],
        "SrcBytes": [800, 64],
        "Proto": ["tcp", "udp"],
        "State": ["CON", "INT"],
    })
    mat = adapter.adapt_dataframe(df, source_schema="CTU_13")
    assert mat.shape == (2, 84)
    assert np.isfinite(mat).all()
    dur_idx = adapter.canonical_columns.index("Flow Duration")
    fwd_pkts_idx = adapter.canonical_columns.index("Total Fwd Packets")
    assert mat[0, dur_idx] == 12.5
    assert mat[0, fwd_pkts_idx] == 10.0


def test_ood_detector_loads_canonical_feature_names_and_handles_standardized():
    ood = OODDetector()
    assert ood.feature_names[0] == "Flow Duration"
    assert ood.feature_names[77] == "ttl_mean"

    zero_z = np.zeros(84, dtype=np.float32)
    res_std = ood.evaluate_vector(zero_z, is_standardized=True)
    assert res_std["is_ood"] is False
    assert res_std["drift_score"] == 0.0


def test_pcap_imputer_preserves_standardized_and_populates_canonical_raw_cols():
    rng = np.random.default_rng(7)
    z_mat = rng.normal(loc=0.0, scale=1.0, size=(4, 84)).astype(np.float32)
    z_mat[:, 77] = 0.0
    out_z = DynamicPCAPImputer.impute_dynamics(z_mat)
    np.testing.assert_allclose(out_z, z_mat)

    raw = np.zeros((3, 84), dtype=np.float32)
    raw[:, 0] = [500.0, 2000.0, 100.0]
    raw[:, 1] = [2.0, 200.0, 1.0]
    out_raw = DynamicPCAPImputer.impute_dynamics(raw)
    assert np.all(out_raw[:, 77] >= 64.0)   # ttl_mean
    assert np.all(out_raw[:, 79] > 0.0)     # tcp_window_mean
    assert np.all(out_raw[:, 82] == 0.0)    # ip_fragment_flag_present


def test_dual_explainer_handles_sparse_logreg_class_indices():
    wm = WorldModel(input_size=84, hidden_size=128, num_layers=2, num_classes=13, use_attention=True)
    coefs = np.zeros((12, 84), dtype=np.float32)
    coefs[-1, 5] = 3.25
    mock_sec = SimpleNamespace(
        coef_=coefs,
        classes_=np.array([0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12]),
        predict_proba=lambda x: np.array([[0.0] * 11 + [1.0]]),
    )
    classes = [f"C{i}" for i in range(13)]
    feats = [f"feat_{i}" for i in range(84)]
    explainer = DualEngineExplainer(wm, mock_sec, feats, classes, device="cpu")
    seq = np.zeros((3, 84), dtype=np.float32)
    seq[-1, 5] = 2.0
    res = explainer.explain_dual_prediction(seq)
    assert "temporal_world_model_attribution" in res
    assert "tabular_secondary_attribution" in res


def test_mitre_kg_benign_returns_complete_schema():
    reasoner = SymbolicMitreReasoner()
    res = reasoner.explain_attack_progression("BENIGN", confidence=0.98, top_features=[])
    for key in (
        "status",
        "host_ip",
        "target_ip",
        "predicted_class",
        "confidence",
        "mitre_stage_id",
        "mitre_stage_name",
        "mitre_tactic_id",
        "mitre_tactic_name",
        "mitre_technique_id",
        "mitre_technique_name",
        "lifecycle_transition",
        "forensic_narrative",
    ):
        assert key in res
    assert res["mitre_stage_id"] == 0
    assert res["predicted_class"] == "BENIGN"


def test_pcap_stream_extractor_populates_canonical_packet_indices(tmp_path):
    from scapy.all import IP, TCP, wrpcap

    pcap_path = tmp_path / "synthetic_flow.pcap"
    pkts = [
        IP(src="10.0.0.1", dst="10.0.0.2", ttl=64) / TCP(sport=12345, dport=443, flags="S", window=8192, seq=100),
        IP(src="10.0.0.1", dst="10.0.0.2", ttl=64) / TCP(sport=12345, dport=443, flags="PA", window=16384, seq=101) / (b"X" * 100),
    ]
    wrpcap(str(pcap_path), pkts)

    extractor = UniversalPCAPExtractor()
    res = extractor.extract_pcap_to_state_sequence(str(pcap_path))
    seq = np.array(res["state_sequence"], dtype=np.float32)
    assert seq.shape == (3, 84)
    pkt_feats = res["packet_features"]
    assert pkt_feats["ttl_mean_sample"] == 64.0
    assert pkt_feats["tcp_window_mean_sample"] == 12288.0
    assert pkt_feats["tcp_window_min_sample"] == 8192.0
    assert pkt_feats["tcp_window_max_sample"] == 16384.0
    assert pkt_feats["syn_flag_count_sample"] == 1.0


def test_restored_checkpoints_and_demo_predictions():
    ckpt_dir = PROJECT_ROOT / "models" / "checkpoints"
    manifest = json.loads((ckpt_dir / "feature_columns.json").read_text())
    classes = manifest["classes"]
    assert manifest["numeric_features"] == get_numeric_feature_names(include_packet_level=True)

    lr = joblib.load(ckpt_dir / "ensemble_logreg.joblib")
    assert len(lr.classes_) == 13
    assert lr.coef_.shape == (13, 84)

    ckpt = torch.load(ckpt_dir / "world_model_v1.pt", map_location="cpu", weights_only=False)
    wm = WorldModel(input_size=84, hidden_size=128, num_layers=2, num_classes=13, use_attention=True)
    wm.load_state_dict(ckpt["model_state_dict"], strict=True)
    wm.eval()

    guard = FrozenReferenceScalerGuard(ckpt_dir / "scaler.joblib")
    adapter = CrossDatasetSchemaAdapter()

    expected = {
        "1_BENIGN_Normal_Enterprise_Traffic.csv": False,
        "2_Botnet_Ares_C2_Periodic_Beacon.csv": True,
        "3_SSH_FTP_Patator_BruteForce.csv": True,
        "4_Volumetric_DDoS_Hulk_Flood.csv": True,
        "5_CII_SCADA_Infiltration_Attack.csv": True,
        "6_CICIoT2023_SmartGrid_IoT_Flood.csv": True,
    }
    for fname, is_attack in expected.items():
        df = pd.read_csv(PROJECT_ROOT / "demo_test_csvs" / fname)
        raw_mat = adapter.adapt_dataframe(df)
        if DynamicPCAPImputer.is_already_standardized(raw_mat):
            x_in = raw_mat.astype(np.float32)
        else:
            x_in = guard.guard_batch(DynamicPCAPImputer.impute_dynamics(raw_mat))
        seq = x_in[-3:]
        with torch.no_grad():
            wm_p = torch.softmax(wm(torch.from_numpy(seq).unsqueeze(0))["class_logits"][0], -1).numpy()
        sec_p = lr.predict_proba(seq[-1:])[0]
        blend = 0.6 * wm_p + 0.4 * sec_p
        pred_cls = classes[int(np.argmax(blend))]
        if is_attack:
            assert pred_cls != "BENIGN", f"Expected attack for {fname}, got {pred_cls}"
        else:
            assert pred_cls == "BENIGN", f"Expected BENIGN for {fname}, got {pred_cls}"


def test_server_load_assets_and_predict_sequence(monkeypatch):
    """Verifies src.api.server imports cleanly and executes predict_sequence and ingest_telemetry_file."""
    import asyncio
    import types

    if "fastapi" not in sys.modules:
        try:
            import fastapi  # noqa: F401
        except ImportError:
            class _DummyApp:
                def __init__(self, *a, **kw):
                    pass

                def add_middleware(self, *a, **kw):
                    pass

                def on_event(self, *a, **kw):
                    return lambda fn: fn

                def get(self, *a, **kw):
                    return lambda fn: fn

                def post(self, *a, **kw):
                    return lambda fn: fn

            class _HTTPException(Exception):
                def __init__(self, status_code=500, detail=""):
                    self.status_code = status_code
                    self.detail = detail

            fa = types.ModuleType("fastapi")
            fa.FastAPI = _DummyApp
            fa.HTTPException = _HTTPException
            fa.UploadFile = object
            fa.File = lambda *a, **kw: None
            fa.Depends = lambda *a, **kw: None
            fa.Security = lambda *a, **kw: None

            fa_mw = types.ModuleType("fastapi.middleware")
            fa_cors = types.ModuleType("fastapi.middleware.cors")
            fa_cors.CORSMiddleware = object

            fa_sec = types.ModuleType("fastapi.security")
            fa_sec.HTTPBearer = lambda *a, **kw: None
            fa_sec.HTTPAuthorizationCredentials = object

            for name, mod in [
                ("fastapi", fa),
                ("fastapi.middleware", fa_mw),
                ("fastapi.middleware.cors", fa_cors),
                ("fastapi.security", fa_sec),
            ]:
                monkeypatch.setitem(sys.modules, name, mod)

    if "pydantic" not in sys.modules:
        try:
            import pydantic  # noqa: F401
        except ImportError:
            class _FieldSpec:
                def __init__(self, default=None):
                    self.default = default

            class _BaseModel:
                def __init__(self, **kwargs):
                    for base in reversed(self.__class__.__mro__):
                        for k, v in base.__dict__.items():
                            if k.startswith("_") or callable(v):
                                continue
                            val = v.default if isinstance(v, _FieldSpec) else v
                            setattr(self, k, val)
                    for k, v in kwargs.items():
                        setattr(self, k, v)

            pyd = types.ModuleType("pydantic")
            pyd.BaseModel = _BaseModel
            pyd.Field = lambda default=None, **kw: _FieldSpec(default)
            monkeypatch.setitem(sys.modules, "pydantic", pyd)

    if "sqlalchemy" not in sys.modules:
        try:
            import sqlalchemy  # noqa: F401
        except ImportError:
            class _NoopDBManager:
                def save_incident(self, *a, **kw):
                    return None

                def get_all_incidents(self, limit=50):
                    return []

            db_mod = types.ModuleType("src.database")
            db_inner = types.ModuleType("src.database.db")
            _db_inst = _NoopDBManager()
            db_mod.DatabaseManager = object
            db_mod.IncidentRecord = object
            db_mod.EvidenceRecord = object
            db_mod.get_db_manager = lambda: _db_inst
            db_inner.DatabaseManager = object
            db_inner.IncidentRecord = object
            db_inner.EvidenceRecord = object
            db_inner.get_db_manager = lambda: _db_inst
            monkeypatch.setitem(sys.modules, "src.database", db_mod)
            monkeypatch.setitem(sys.modules, "src.database.db", db_inner)

    sys.modules.pop("src.api.server", None)
    import src.api.server as srv

    srv.load_system_assets()
    res_benign = srv.predict_sequence(srv.PredictRequest(scenario_id="1_BENIGN", k_steps=3))
    assert res_benign["predicted_class"] == "BENIGN"
    assert res_benign["threat_probability"] < 0.1
    assert len(res_benign["k_step_rollout"]) == 3
    assert "tabular_threat_prob" in res_benign["dual_engine_breakdown"]

    res_bot = srv.predict_sequence(srv.PredictRequest(scenario_id="2_Bot", k_steps=3))
    assert res_bot["predicted_class"] != "BENIGN"
    assert res_bot["threat_probability"] > 0.5

    class _DummyUploadFile:
        def __init__(self, path: Path):
            self.filename = path.name
            self._bytes = path.read_bytes()

        async def read(self):
            return self._bytes

    csv_ingest = asyncio.run(
        srv.ingest_telemetry_file(_DummyUploadFile(PROJECT_ROOT / "demo_test_csvs" / "1_BENIGN_Normal_Enterprise_Traffic.csv"))
    )
    assert csv_ingest["status"] == "success"
    assert csv_ingest["pcap_telemetry"] == {}
