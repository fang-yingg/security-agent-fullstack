"""CICIDS2017 数据集下载脚本.

完整数据集约 3-5 GB (7个CSV文件), 来源:
  - 官方: https://www.unb.ca/cic/datasets/ids-2017.html  (需填表)
  - Kaggle: https://www.kaggle.com/datasets/cicdataset/cicids2017

用法:
  方式A (Kaggle, 需注册+API key):
    mkdir -p ~/.kaggle
    echo '{"username":"YOUR_USER","key":"YOUR_KEY"}' > ~/.kaggle/kaggle.json
    chmod 600 ~/.kaggle/kaggle.json
    pip install kaggle --break-system-packages
    kaggle datasets download cicdataset/cicids2017 -p data/datasets/cicids2017/
    unzip data/datasets/cicids2017/cicids2017.zip -d data/datasets/cicids2017/

  方式B (浏览器手动下载, 推荐):
    1. 打开 https://www.unb.ca/cic/datasets/ids-2017.html
    2. 填写表单 → 获取下载链接
    3. 下载全部CSV到 data/datasets/cicids2017/
    4. 运行: python -m ai.detection.prepare_data

验证: python -m ai.detection.data_loader data/datasets/cicids2017/combined.csv
"""
print(__doc__)
