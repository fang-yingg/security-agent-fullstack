"""CICIDS2017 数据集预处理: 合并CSV → 分割训练/测试 → 输出numpy.

用法:
    python -m ai.detection.prepare_data
    python -m ai.detection.prepare_data --csv_dir data/datasets/cicids2017
"""
import os
import sys
import argparse
import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split


def merge_csvs(csv_dir: str) -> str:
    """合并目录下所有 CSV 文件为 combined.csv."""
    csv_files = sorted(Path(csv_dir).glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"目录 {csv_dir} 中无 CSV 文件")

    print(f"合并 {len(csv_files)} 个文件...")
    dfs = []
    for f in csv_files:
        try:
            chunk = pd.read_csv(f, encoding='utf-8', on_bad_lines='skip', low_memory=False)
            dfs.append(chunk)
            print(f"  {f.name}: {len(chunk)} 行")
        except Exception as e:
            print(f"  [跳过] {f.name}: {e}")

    combined = pd.concat(dfs, ignore_index=True)
    output = os.path.join(csv_dir, "combined.csv")
    combined.to_csv(output, index=False)
    print(f"合并完成 → {output} ({len(combined)} 行)")
    return output


def prepare_data(csv_path: str, output_dir: str = "data/processed",
                 test_size: float = 0.2, max_samples: int = 100000):
    """加载合并后的 CSV, 清洗, 分割, 输出 train/test numpy 文件."""
    os.makedirs(output_dir, exist_ok=True)

    df = pd.read_csv(csv_path, encoding='utf-8', on_bad_lines='skip', low_memory=False)
    df = df.replace([np.inf, -np.inf], np.nan).dropna()

    # 标签: BENIGN=0, 攻击=1
    label_col = df.columns[-1]
    df['label'] = (df[label_col].astype(str).str.strip().str.upper() != 'BENIGN').astype(int)

    # 特征列
    skip = ['Source IP', 'Destination IP', ' Timestamp', 'Flow ID',
            'SimillarHTTP', 'Fwd Header Length.1', label_col]
    feature_cols = [c for c in df.columns if c != 'label' and c not in skip
                    and not any(p in str(c) for p in skip)]

    X = df[feature_cols].values.astype(np.float32)
    y = df['label'].values.astype(np.int64)

    # 标准化
    X = (X - X.mean(axis=0)) / (X.std(axis=0) + 1e-8)

    # 采样
    if len(X) > max_samples:
        benign = np.where(y == 0)[0]
        attack = np.where(y == 1)[0]
        n_each = max_samples // 2
        idx = np.concatenate([
            np.random.choice(benign, min(n_each, len(benign)), replace=False),
            np.random.choice(attack, min(n_each, len(attack)), replace=False),
        ])
        X, y = X[idx], y[idx]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, stratify=y, random_state=42
    )

    train_path = os.path.join(output_dir, "cicids_train.npy")
    test_path = os.path.join(output_dir, "cicids_test.npy")
    np.save(train_path, {"X": X_train, "y": y_train})
    np.save(test_path, {"X": X_test, "y": y_test})

    print(f"训练集: {len(X_train)} ({len(np.where(y_train==1)[0])} 攻击)")
    print(f"测试集: {len(X_test)} ({len(np.where(y_test==1)[0])} 攻击)")
    print(f"特征数: {X.shape[1]}")
    print(f"已保存: {train_path}, {test_path}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv_dir", default="data/datasets/cicids2017")
    parser.add_argument("--output", default="data/processed")
    parser.add_argument("--max_samples", type=int, default=100000)
    args = parser.parse_args()

    csv_path = os.path.join(args.csv_dir, "combined.csv")
    if not os.path.exists(csv_path):
        csv_path = merge_csvs(args.csv_dir)

    prepare_data(csv_path, args.output, max_samples=args.max_samples)


if __name__ == "__main__":
    main()
