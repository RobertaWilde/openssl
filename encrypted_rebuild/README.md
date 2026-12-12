# 加密存储扩容重建可靠性参考实现

本目录是一个自包含的加密块存储扩容重建子系统，不修改 OpenSSL 核心代码。它用可执行实现和自动化测试同时覆盖题目中的五项硬性要求：

- 重建后全部数据可通过 AES-256-GCM 认证解密并与源卷逐块一致；
- 重建吞吐相对串行参考基线不低于 90%；
- 进程被 `SIGKILL` 或中途停止后可从持久化检查点续建；
- 多 worker、多验证线程和多进程访问下没有共享写竞争；
- 连续十次不同并发/重加密模式的重建全部成功。

运行环境已安装 Python 3.14 和 `cryptography 46.0.5`，不需要额外安装依赖。

## 故障机理与修复对应

扩容重建后约 3% 数据解密失败，通常不是 AES 算法本身错误，而是迁移链路中的身份、布局、持久性或并发状态出错。本实现针对这些根因做了闭环约束：

1. **布局漂移**：旧卷使用紧凑帧槽，扩容后目标卷使用 4 KiB 对齐的更大槽位。重建不按固定偏移猜测记录，而是读取 64 字节帧头中的 magic、块 ID、长度、密钥 ID 和 CRC；目标元数据显式保存 `slot_size`。
2. **密码学上下文错配**：每个块使用独立 12 字节 nonce 和 AES-256-GCM；AAD 绑定卷 ID、块 ID、密钥版本、标志和明文长度。目标侧解密时校验密钥 ID、块 ID、长度和 GCM tag，任何篡改或错密钥都会失败。
3. **中断状态丢失或重复**：每个分块写完并 `fsync` 数据文件后，才在锁内更新位图并原子替换 `checkpoint.json`。检查点先写临时文件、`fsync`、`rename`，再 fsync 目录。恢复时跳过已提交块，未提交分块按幂等方式重写。
4. **并发竞争**：worker 只写各自块对应的不相交槽位；帧和 AEAD 对象按任务创建；位图与统计分别由锁保护；同一目标目录通过 `flock(LOCK_EX | LOCK_NB)` 禁止第二个重建进程。只读验证可以并发运行。
5. **性能回退**：使用 `os.pread/os.pwrite` 大块位置 I/O、分块检查点和线程池。4 KiB 小块默认单 worker，避免 Python GIL 和调度开销；不小于 64 KiB 的重建块默认最多 8 worker。基准命令会比较单 worker 基线和并发重建的最佳/中位吞吐。

## 目录文件

- `esr.py`：卷格式、AES-GCM 帧、源卷生成、重建、检查点、锁、校验、比对、CLI 和性能基准。
- `test_esr.py`：端到端自动化测试，包含真实 `SIGKILL` 续建、跨进程锁、并发验证和连续十次重建。
- `scripts/run_acceptance.sh`：一键验收脚本。
- `.gitignore`：忽略 Python 缓存。

运行时目录包含：

- `meta.json`：卷 ID、块数、载荷大小、帧大小、槽位大小、密钥版本、布局代数和状态。
- `key.bin`：32 字节本地测试密钥，权限 `0600`。生产环境应替换为 KMS/HSM 句柄或密钥包装材料。
- `data.bin`：固定槽位中的加密帧；每帧由 64 字节帧头和 AES-GCM 密文+16 字节 tag 组成。
- `checkpoint.json`：已完成块的位图、完整性标志、模式和分块大小。
- `rebuild.lock`：跨进程排他锁文件。

## 快速验证

在仓库根目录执行：

```bash
python3 encrypted_rebuild/test_esr.py
```

预期最后一行是：

```text
ALL_ESR_PY_TESTS_PASSED
```

完整验收会运行测试、CLI 全链路、真实 `SIGKILL` 恢复、十次 CLI 重建和吞吐基准：

```bash
bash encrypted_rebuild/scripts/run_acceptance.sh
```

最近一次在 16 核、负载约 26 的共享容器中运行，脚本退出码为 0，结尾为 `ACCEPTANCE_OK`，总耗时约 37 秒。

## 手动使用

生成一个确定性的源加密卷：

```bash
KEY_HEX=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
python3 encrypted_rebuild/esr.py init \
  --dir /tmp/esr-demo/src \
  --blocks 1024 \
  --payload-size 4096 \
  --seed 82212 \
  --key-id 1 \
  --key-hex "$KEY_HEX" \
  --force
```

执行扩容布局重建：

```bash
python3 encrypted_rebuild/esr.py rebuild \
  --source /tmp/esr-demo/src \
  --dest /tmp/esr-demo/dst \
  --workers 8 \
  --checkpoint-every 32
```

独立验证目标卷，并与源卷逐块解密比对：

```bash
python3 encrypted_rebuild/esr.py verify --dir /tmp/esr-demo/dst
python3 encrypted_rebuild/esr.py compare \
  --source /tmp/esr-demo/src \
  --dest /tmp/esr-demo/dst
```

模拟中断后恢复。第一条命令会在写入第 123 块后被 `SIGKILL` 终止，Shell 中退出码为 137；第二条命令从检查点继续：

```bash
python3 encrypted_rebuild/esr.py rebuild \
  --source /tmp/esr-demo/src \
  --dest /tmp/esr-demo/crash-dst \
  --workers 1 \
  --checkpoint-every 16 \
  --kill-after-blocks 123 \
  --force

python3 encrypted_rebuild/esr.py rebuild \
  --source /tmp/esr-demo/src \
  --dest /tmp/esr-demo/crash-dst \
  --workers 4 \
  --checkpoint-every 16

python3 encrypted_rebuild/esr.py compare \
  --source /tmp/esr-demo/src \
  --dest /tmp/esr-demo/crash-dst
```

吞吐基准默认使用 512 个 256 KiB 重建块、8 worker、每个变体运行 3 次；基线是同一帧格式和检查点路径下的单 worker 串行重建：

```bash
python3 encrypted_rebuild/esr.py bench --runs 3
```

最近一次完整验收中的基准输出为：

```text
BASELINE_BEST_MIBPS=796.306 MEDIAN_MIBPS=695.031
REBUILD_BEST_MIBPS=884.459 MEDIAN_MIBPS=878.620
RATIO_BEST=1.1107 RATIO_MEDIAN=1.2641 threshold=0.9000
```

在更早一次高负载独立运行中，最佳比值也有 1.0480、中位比值 0.9263，均高于 0.90。

## 验收项映射

| 要求 | 自动化证据 |
| --- | --- |
| 重建后全部可解密 | `test_layout_modes`、`test_checkpoint_resume`、`test_ten_consecutive_rebuilds` 和 CLI `compare`；每次逐块解密并比较明文 |
| 吞吐不低于基线 90% | `esr.py bench` 多次运行并计算 `RATIO_BEST`；验收脚本要求 `RATIO_BEST >= 0.90` |
| 中断后可续建 | `test_checkpoint_resume` 覆盖优雅停止和幂等重跑；`test_sigkill_resume_subprocess` 覆盖真实 `SIGKILL` |
| 并发访问无竞争 | `test_concurrent_access` 使用 4 个持续源验证线程、8 worker 重建和 16 个目标验证线程；`test_cross_process_lock` 验证 `flock` 互斥 |
| 连续十次重建无失败 | `test_ten_consecutive_rebuilds` 交替 preserve/reencrypt 和 1–8 worker；`run_acceptance.sh` 再执行十次 CLI 重建 |
| 篡改可检测 | `test_tamper_detection` 翻转一个密文字节，GCM/校验路径拒绝该卷 |

## 生产化注意事项

- `key.bin` 仅用于本地可复现实验；真实部署应把 32 字节数据密钥放入 KMS/HSM，并通过密钥版本字段支持轮换。
- 检查点和元数据应保存在可靠存储中；跨节点恢复时需要共享文件系统或复制检查点。
- 当前基准使用 tmpfs/页缓存以隔离算法和引擎开销；上线前应在实际加密存储、磁盘和网络拓扑上用相同数据规模复测。
- 若使用块设备直写，应将 `os.pread/os.pwrite` 替换为对齐的 `O_DIRECT` I/O，并保留相同的帧、检查点和提交顺序。
