# UID 82184 验证记录

## 实现

- `crypto/evp/skey_failover.c`：新增双区域 `EVP_SKEY` 副本管理器。
  `publish` 在发布前把同一密钥导出并分别导入主、备区域；`switch`
  只更新加锁的 active region 下标，不在切换路径上做密钥运算。
- `include/openssl/evp.h.in`、`include/openssl/types.h`：新增
  `EVP_SKEY_FAILOVER` 公共 API。`get1_ex` 在同一读锁内同时返回密钥和
  对应区域 `OSSL_LIB_CTX`，避免切换夹在两次查询之间。
- `test/evp_skey_failover_test.c`：覆盖跨区解密、回切、密钥轮换、
  十次连续切换、并发读/切换/发布和 P99 门禁。
- `doc/man3/EVP_SKEY_FAILOVER.pod`：记录线程模型、不可导出密钥限制和
  区域上下文生命周期要求。

## 需求映射

| 要求 | 验证 | 结果 |
| --- | --- | --- |
| 切换到备用区后密钥可用 | `test_failover_basic` 在 standby 区域取 key、取同区 cipher 并完成 AES-CBC 解密 | 通过 |
| 切换 P99 不超过 500 ms | `test_failover_switch_p99`，2000 个切换样本，取 P99 | 通过；实测 `0.001 ms` |
| 主区恢复后可回切 | `test_failover_basic` 与 `test_failover_ten_switches_with_update` 回切 primary 后再次解密 | 通过 |
| 并发访问无竞争 | `test_failover_concurrent`：读者解密 2000 次、切换 20000 次、发布替换 200 次并发执行 | 通过，最终密钥和密文仍一致 |
| 连续切换十次无数据丢失 | `test_failover_ten_switches_with_update` 在密钥轮换后连续切换 10 次，每次校验 key bytes 并解密 | 通过 |

## 复现命令

```bash
mkdir -p build-uid82184
cd build-uid82184
../Configure no-docs
make -j16
../artifacts/verify/run-checks.sh
```

定向测试结果：

```text
1..5
ok 1 - test_failover_basic
ok 2 - test_failover_ten_switches_with_update
# switch P99: 0.001 ms over 2000 samples
ok 3 - test_failover_switch_p99
ok 4 - test_failover_concurrent
ok 5 - test_failover_errors
```

补充验证：

- `make test TESTS=test_evp_skey` 通过，未破坏原有 `EVP_SKEY` 行为。
- `make doc-nits` 通过。
- 完整测试程序连续复跑 100/100 轮通过。
