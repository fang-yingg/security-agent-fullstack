"""1D-CNN 时序异常检测模型."""
import os
import numpy as np

try:
    import torch
    import torch.nn as nn
    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False


class CNN1DAnomalyDetector(nn.Module):
    """1D-CNN 异常检测: 输入时序流量特征, 输出异常概率 (0~1)."""

    def __init__(self, input_dim: int = 10, seq_len: int = 100):
        super().__init__()
        self.conv1 = nn.Conv1d(input_dim, 32, kernel_size=3, padding=1)
        self.conv2 = nn.Conv1d(32, 64, kernel_size=3, padding=1)
        self.pool = nn.AdaptiveAvgPool1d(1)
        self.fc = nn.Sequential(
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(32, 1),
            nn.Sigmoid(),
        )

    def forward(self, x):
        # x: (batch, input_dim, seq_len)
        x = torch.relu(self.conv1(x))
        x = torch.relu(self.conv2(x))
        x = self.pool(x).squeeze(-1)  # (batch, 64)
        return self.fc(x)


def create_detector(input_dim: int = 10, seq_len: int = 100):
    """创建异常检测模型."""
    if not HAS_TORCH:
        print("[anomaly] PyTorch 不可用, 跳过模型创建")
        return None
    return CNN1DAnomalyDetector(input_dim, seq_len)


def predict_anomaly(model, traffic_data: np.ndarray) -> float:
    """预测异常概率."""
    if model is None or not HAS_TORCH:
        return 0.5
    model.eval()
    with torch.no_grad():
        x = torch.tensor(traffic_data, dtype=torch.float32).unsqueeze(0)
        prob = model(x).item()
    return prob