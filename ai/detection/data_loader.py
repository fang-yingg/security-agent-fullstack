"""CICIDS2017 数据集加载器 —— 网络流量特征 → 1D-CNN 时序向量."""
import os
import numpy as np
import pandas as pd


class CICIDSDataset:
    """CICIDS2017 数据集: CSV → (X, y) 张量.

    X 形状: (N, 1, num_features) — 适配 CNN1DAnomalyDetector
    y 形状: (N,) — 0=BENIGN, 1=攻击
    """

    def __init__(self, csv_path: str, max_samples: int = 50000):
        if not os.path.exists(csv_path):
            raise FileNotFoundError(f"数据集文件不存在: {csv_path}")

        df = pd.read_csv(csv_path, encoding='utf-8', on_bad_lines='skip', low_memory=False)
        df = df.replace([np.inf, -np.inf], np.nan).dropna()

        # 标签二分类: BENIGN=0, 其他=1
        label_col = df.columns[-1]
        self._label_col = label_col
        df['label'] = (df[label_col].astype(str).str.strip().str.upper() != 'BENIGN').astype(int)

        # 特征列: 排除标签、IP、时间戳、Flow ID
        skip_patterns = ['Source IP', 'Destination IP', ' Timestamp', 'Flow ID',
                         'SimillarHTTP', 'Fwd Header Length.1']
        feature_cols = [c for c in df.columns
                        if c != label_col and c != 'label'
                        and not any(p in str(c) for p in skip_patterns)]

        X = df[feature_cols].values.astype(np.float32)
        y = df['label'].values.astype(np.int64)

        # Z-score 标准化
        mean, std = X.mean(axis=0), X.std(axis=0)
        X = (X - mean) / (std + 1e-8)

        # 平衡采样
        if max_samples and len(X) > max_samples:
            idx = self._balance_sample(y, max_samples)
            X, y = X[idx], y[idx]

        self.X = X  # (N, num_features)
        self.y = y
        self.num_features = X.shape[1]

    def _balance_sample(self, y: np.ndarray, n: int) -> np.ndarray:
        benign = np.where(y == 0)[0]
        attack = np.where(y == 1)[0]
        n_each = n // 2
        chosen = np.concatenate([
            np.random.choice(benign, min(n_each, len(benign)), replace=False),
            np.random.choice(attack, min(n_each, len(attack)), replace=False),
        ])
        np.random.shuffle(chosen)
        return chosen

    def __len__(self):
        return len(self.X)

    def __getitem__(self, idx):
        # 返回 (1, num_features) 形状的单样本，适配 Conv1d(input_dim=1)
        return self.X[idx].reshape(1, -1).copy(), self.y[idx]

    def stats(self) -> dict:
        benign = int((self.y == 0).sum())
        attack = int((self.y == 1).sum())
        return {"total": len(self), "benign": benign, "attack": attack,
                "features": self.num_features}


def load_numpy(train_path: str, test_path: str) -> tuple:
    """加载预处理后的 numpy 数据."""
    return (np.load(train_path),
            np.load(test_path))


if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else "data/datasets/cicids2017/combined.csv"
    if not os.path.exists(path):
        print(f"文件不存在: {path}\n请先运行 prepare_data.py 或下载数据集")
        sys.exit(1)
    ds = CICIDSDataset(path)
    print(f"样本: {ds.stats()}")
    print(f"X shape: {ds.X.shape}")
    print(f"y distribution: 0={int((ds.y==0).sum())}, 1={int((ds.y==1).sum())}")
