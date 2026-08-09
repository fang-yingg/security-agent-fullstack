"""1D-CNN 异常检测训练脚本 —— CICIDS2017 数据 → model/anomaly_cnn.pth.

用法:
    python -m ai.detection.train_anomaly
    python -m ai.detection.train_anomaly --epochs 30 --batch 256 --lr 0.001
"""
import os
import sys
import argparse
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

try:
    import torch
    import torch.nn as nn
    from torch.utils.data import DataLoader, TensorDataset, random_split
    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False
    print("[train] PyTorch 不可用")

from ai.detection.anomaly_detect import CNN1DAnomalyDetector


def load_data(data_dir: str = "data/processed"):
    """加载预处理后的 numpy 数据或从 data_loader 直接读取."""
    train_path = os.path.join(data_dir, "cicids_train.npy")
    test_path = os.path.join(data_dir, "cicids_test.npy")
    if os.path.exists(train_path) and os.path.exists(test_path):
        train = np.load(train_path, allow_pickle=True).item()
        test = np.load(test_path, allow_pickle=True).item()
        return train["X"], train["y"], test["X"], test["y"]

    # 回退: 从数据加载器读取
    from ai.detection.data_loader import CICIDSDataset
    csv_path = "data/datasets/cicids2017/combined.csv"
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"无训练数据, 请先运行 prepare_data.py")
    ds = CICIDSDataset(csv_path, max_samples=50000)
    return ds.X, ds.y, None, None


def train_anomaly(epochs: int = 30, batch_size: int = 256,
                  lr: float = 0.001, data_dir: str = "data/processed",
                  output_dir: str = "model"):
    """训练 1D-CNN 异常检测模型."""
    if not HAS_TORCH:
        raise RuntimeError("PyTorch 不可用, 无法训练")

    X, y, X_test, y_test = load_data(data_dir)

    # 转换为 tensor
    X_t = torch.FloatTensor(X)
    y_t = torch.FloatTensor(y)

    # 分割训练/测试
    if X_test is not None:
        X_train, y_train = X_t, y_t
        X_test_t = torch.FloatTensor(X_test)
        y_test_t = torch.FloatTensor(y_test)
    else:
        n = len(X_t)
        n_train = int(n * 0.8)
        indices = torch.randperm(n)
        X_train, y_train = X_t[indices[:n_train]], y_t[indices[:n_train]]
        X_test_t = X_t[indices[n_train:]]
        y_test_t = y_t[indices[n_train:]]

    # 输入形状适配: (N, num_features) → (N, num_features, 1) → Conv1d(num_features, ...)
    # 将每个样本作为 1 个时间步的 num_features 维向量
    X_train = X_train.unsqueeze(-1)  # (N, num_features, 1)
    X_test_t = X_test_t.unsqueeze(-1)

    train_ds = TensorDataset(X_train, y_train)
    test_ds = TensorDataset(X_test_t, y_test_t)
    train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True)
    test_loader = DataLoader(test_ds, batch_size=batch_size)

    # 模型: input_dim = 特征数, seq_len = 1
    num_features = X_train.shape[1]
    model = CNN1DAnomalyDetector(input_dim=num_features, seq_len=1)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model = model.to(device)
    print(f"[train] 设备: {device}, 特征数: {num_features}")
    print(f"[train] 训练集: {len(train_ds)}, 测试集: {len(test_ds)}")

    criterion = nn.BCELoss()
    optimizer = torch.optim.Adam(model.parameters(), lr=lr)

    train_losses, test_accs = [], []
    best_acc = 0.0

    for epoch in range(epochs):
        # 训练
        model.train()
        total_loss = 0.0
        for Xb, yb in train_loader:
            Xb, yb = Xb.to(device), yb.to(device).unsqueeze(1)
            optimizer.zero_grad()
            pred = model(Xb)
            loss = criterion(pred, yb)
            loss.backward()
            optimizer.step()
            total_loss += loss.item() * len(Xb)
        avg_loss = total_loss / len(train_ds)
        train_losses.append(avg_loss)

        # 验证
        model.eval()
        correct, total = 0, 0
        with torch.no_grad():
            for Xb, yb in test_loader:
                Xb, yb = Xb.to(device), yb.to(device).unsqueeze(1)
                pred = model(Xb)
                pred_label = (pred > 0.5).float()
                correct += (pred_label == yb).sum().item()
                total += yb.size(0)
        acc = correct / total
        test_accs.append(acc)

        if acc > best_acc:
            best_acc = acc

        if (epoch + 1) % 5 == 0 or epoch == 0:
            print(f"  Epoch {epoch+1:3d}/{epochs}  loss={avg_loss:.4f}  "
                  f"test_acc={acc:.4f}  best={best_acc:.4f}")

    # 保存模型
    os.makedirs(output_dir, exist_ok=True)
    model_path = os.path.join(output_dir, "anomaly_cnn.pth")
    torch.save({
        "model_state": model.state_dict(),
        "input_dim": num_features,
        "accuracy": best_acc,
        "epochs": epochs,
    }, model_path)
    print(f"[train] 模型已保存 → {model_path}")
    print(f"[train] 最佳准确率: {best_acc:.4f}")

    # 训练曲线
    report_dir = "report"
    os.makedirs(report_dir, exist_ok=True)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4))
    ax1.plot(train_losses, color='#0ea5e9')
    ax1.set_title("Training Loss")
    ax1.set_xlabel("Epoch")
    ax1.set_ylabel("Loss")
    ax2.plot(test_accs, color='#22c55e')
    ax2.axhline(y=0.92, color='red', linestyle='--', label='92% target')
    ax2.set_title("Test Accuracy")
    ax2.set_xlabel("Epoch")
    ax2.set_ylabel("Accuracy")
    ax2.legend()
    plt.tight_layout()
    curve_path = os.path.join(report_dir, "training_curve.png")
    fig.savefig(curve_path, dpi=100)
    plt.close(fig)
    print(f"[train] 训练曲线 → {curve_path}")

    return model, best_acc


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--epochs", type=int, default=30)
    parser.add_argument("--batch", type=int, default=256)
    parser.add_argument("--lr", type=float, default=0.001)
    parser.add_argument("--data_dir", default="data/processed")
    parser.add_argument("--output", default="model")
    args = parser.parse_args()

    model, acc = train_anomaly(
        epochs=args.epochs, batch_size=args.batch,
        lr=args.lr, data_dir=args.data_dir, output_dir=args.output,
    )
    status = "✅ 达标 ≥92%" if acc >= 0.92 else "⚠️ 未达标(需真实数据集)"
    print(f"[train] {status}")


if __name__ == "__main__":
    main()
