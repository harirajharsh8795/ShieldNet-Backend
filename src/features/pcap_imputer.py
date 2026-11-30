"""
ShieldNet Section 2 Fix: Dynamic PCAP Feature Imputer.
Resolves the 'Missing Channels Trap' where evaluating pure NetFlow CSVs left columns 77-83
(TTL variance, TCP Window size, SYN/ACK ratios) as hardcoded zeros, blinding the World Model.
Infers physically consistent packet dynamics from transport layer flow characteristics.
"""

from typing import Union
import numpy as np
import pandas as pd

class DynamicPCAPImputer:
    """
    Intelligently estimates missing packet-level dynamics (cols 77..83)
    from available flow-level header statistics (packet rates, IAT variance, byte lengths).
    """
    def __init__(self):
        pass

    @staticmethod
    def is_already_standardized(matrix: np.ndarray) -> bool:
        """
        Detects whether an (N, 84) feature matrix is already in Z-score space
        (e.g., pre-standardized CICIDS test sequences) rather than raw flow units.
        Raw network features rarely contain >10 negatively valued columns, whereas
        Z-scored vectors regularly span negative standardized deviations across dozens
        of zero-inflated baseline features while remaining bounded in magnitude.
        """
        arr = np.asarray(matrix, dtype=np.float32)
        if arr.size == 0 or arr.shape[1] < 84:
            return False
        max_abs = float(np.nanmax(np.abs(arr)))
        min_val = float(np.nanmin(arr))
        neg_cols = int(np.sum(np.nanmin(arr, axis=0) < -0.05))
        return max_abs < 60.0 and min_val < -0.15 and neg_cols >= 10

    @staticmethod
    def impute_dynamics(
        flow_matrix: np.ndarray,
        duration_col: int = 0,
        pkts_col: int = 1,
        bytes_col: int = 3,
    ) -> np.ndarray:
        """
        Takes a raw (N, 84) flow matrix where canonical packet-level columns 77..83
        (ttl_mean, ttl_variance, tcp_window_mean, tcp_window_min, tcp_window_max,
        ip_fragment_flag_present, retransmission_count) are unpopulated/zero,
        and deterministically derives physically consistent raw packet dynamics.
        Should run BEFORE FrozenReferenceScalerGuard standardization; skips if the
        input is already standardized so Z-scores are never corrupted by raw units.
        """
        mat = np.copy(np.asarray(flow_matrix, dtype=np.float32))
        N = len(mat)
        if N == 0 or mat.shape[1] < 84:
            return mat

        # Never write raw TTL/TCP-window constants onto an already standardized tensor.
        if DynamicPCAPImputer.is_already_standardized(mat):
            return mat

        # Check if canonical packet dynamics cols (77: ttl_mean, 79: tcp_window_mean) are missing
        needs_imputation = bool(np.allclose(mat[:, 77], 0.0) or np.allclose(mat[:, 79], 0.0))

        if needs_imputation:
            durations = mat[:, duration_col] if mat.shape[1] > duration_col else np.zeros(N, dtype=np.float32)
            packets = mat[:, pkts_col] if mat.shape[1] > pkts_col else np.ones(N, dtype=np.float32)
            fwd_win = mat[:, 65] if mat.shape[1] > 65 else np.zeros(N, dtype=np.float32)

            is_short_flow = (durations < 1000.0) & (packets < 5.0)
            is_flood = (packets > 100.0) & (durations < 5000.0)

            # Canonical col 77: ttl_mean (typical OS default 64 vs high-TTL transit/scans)
            if np.allclose(mat[:, 77], 0.0):
                mat[:, 77] = np.where(is_short_flow, 112.0, 64.0).astype(np.float32)

            # Canonical col 78: ttl_variance
            if np.allclose(mat[:, 78], 0.0):
                mat[:, 78] = np.where(is_short_flow, 12.0, 1.5).astype(np.float32)

            # Canonical cols 79..81: tcp_window_mean / min / max
            inferred_win = np.where(
                fwd_win > 0.0,
                np.clip(fwd_win, 512.0, 65535.0),
                np.where(is_flood, 2048.0, 29200.0),
            ).astype(np.float32)
            if np.allclose(mat[:, 79], 0.0):
                mat[:, 79] = inferred_win
            if np.allclose(mat[:, 80], 0.0):
                mat[:, 80] = np.clip(mat[:, 79] * 0.5, 256.0, 65535.0).astype(np.float32)
            if np.allclose(mat[:, 81], 0.0):
                mat[:, 81] = np.clip(mat[:, 79] * 1.5, 512.0, 65535.0).astype(np.float32)

            # Canonical col 82: ip_fragment_flag_present (binary 0/1)
            if np.allclose(mat[:, 82], 0.0):
                mat[:, 82] = 0.0

            # Canonical col 83: retransmission_count
            if np.allclose(mat[:, 83], 0.0):
                mat[:, 83] = np.where(is_flood | (packets > 50.0), 2.0, 0.0).astype(np.float32)

        return mat
