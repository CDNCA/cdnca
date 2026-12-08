# 社区版可选混淆构建

社区版官方发行使用普通 Go 构建，显式设置 `CE_OBFUSCATE=0`，不传入 garble seed 或映射目录。商业版发行使用混淆构建。以下开关仅供自行构建社区版时选用，不作为社区版官方发行命令：

```bash
CE_OBFUSCATE=1 \
CE_GARBLE_SEED_FILE=/absolute/private/seed \
CE_GARBLE_MAP_DIR=/absolute/private/new-build-records \
CE_DOWNLOAD_BASE=https://downloads.example.invalid/downloads \
scripts/ce-release/build.sh /absolute/build-output
```

其余签名、公钥、源码精确远端提交和运行时输入要求仍遵循构建脚本。seed 文件必须位于源码与发布输出之外，为单链接普通文件且权限不对其他用户开放，内容是 8 字节随机值的 Base64。映射目录必须是包外的全新绝对路径，其父目录已存在。不要把这些私有文件放进仓库、下载树或构建日志。

`CE_GARBLE_INSTALL_PROXY` 可指定工具安装用的模块代理，默认只读使用宿主 Go 模块缓存。工具固定为 `mvdan.cc/garble@v0.18.0`，安装后核对模块校验和；构建使用契约中的 Go 1.27.3 镜像摘要。仅混淆本仓库模块，保持第三方库和标准库的既有构建方式，不使用会抑制 panic 诊断的 `-tiny`。

独立 runner 使用 `GOWORK=off`，其传递依赖的校验和必须写在 `services/control-api/go.sum`；仅有 `go.work.sum` 不足以保证独立构建。缺失校验和时，用可信公共 Go proxy 和 sumdb 核验现有依赖的精确版本后补齐，保持 `-mod=readonly`。在 Go 1.27.3 环境可先执行下列依赖预检，随后仍须完整构建 control-api、gateway 和 runner：

```bash
GOWORK=off go -C services/control-api list -mod=readonly -deps ./cmd/control-upgrade-runner
```

| 二进制 | 额外选项 | 公开证据 |
| --- | --- | --- |
| control-api | 名称混淆 | 主控 `evidence/obfuscation.json` |
| agent-gateway | 名称混淆 | 主控 `evidence/obfuscation.json` |
| control-upgrade-runner | 名称及字面量混淆 | 主控 `evidence/obfuscation.json`，包含独立 runner 哈希 |
| edge-agent | 名称及字面量混淆 | 节点 provenance 的 `obfuscation` 字段 |
| cdnca-edge-agent-helper | 名称混淆 | 节点 provenance 与 SPDX SBOM |

公开证据包含工具版本、模块校验和、工具二进制哈希、固定 builder、组件选项、产物哈希及 seed 摘要。主控证据文件进入逐文件 manifest；节点 provenance 和 SPDX 进入节点 manifest 与升级 bundle 的签名段。Agent 与 helper 在同批构建，recipe 再核对其哈希及 ELF 架构，helper 的安装载荷必须与 SBOM 字节一致。签名仍通过既有外部签名器完成。签名封装、安装包 prepare 和 finalize 会从 manifest 涵盖的证据读取工具与 seed 摘要，使用同一私有 seed 精确重新构建 runner 并比较全部字节；这些步骤也需保留 `CE_OBFUSCATE=1` 和 `CE_GARBLE_SEED_FILE`。缺少私有输入或工具、选项、摘要不一致会中止，不接受只比较声明的哈希。

包外 `control/reverse.json` 和 `edge/reverse.json` 保留 seed、组件目标、链接选项和源码身份，权限分别为目录 `0700`、文件 `0600`。这些记录供匹配源码及工具链后执行 `garble reverse` 使用，不会复制到下载目录。失败构建保留已写的包外诊断记录，不宣称发行成功；再次构建使用新的映射目录。

`BUILD` 记录构建模式与 seed 摘要；同一个输出目录切换模式或 seed 时，带源码身份的载荷会重新构建，避免复用普通 Go 旧包。无开关及 `CE_OBFUSCATE=0` 使用原先普通 Go 路径。全新安装、升级、运行时、实际版本回读与签名校验仍属于正式发布门禁；构建契约测试不替代这些验收。
