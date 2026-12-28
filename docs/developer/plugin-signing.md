# 插件发布者签名工具 cdnca-plugin

插件发布者用自己的 Ed25519 私钥完成三项操作。

1. 在卖家站“开发者证书”页登记公钥时，证明你持有对应的私钥（签名平台给出的挑战）。
2. 给清单签名，生成 `integrity` 段。
3. 用平台签发的开发者证书给本次发布的全部文件签名，生成 `publisher_proof`。

`cdnca-plugin` 在本机离线签名和验签。社区版不包含卖家后台、签发服务或本机进程插件运行时。请使用市场提供的工具，私钥始终由签名人保管。

在社区版「插件商店」中打开插件详情，展开版本历史里的签名标记，即可查看签名主体、复签时间、证书序列号与清单 SHA-256。该标记来自市场核验结果。旧版本或核验信息不完整时不显示。需要独立验证原件时，见下文第 5 节。

首次使用请先检查工具用法中是否列出 `sign-release` 和 `verify-release`。证书由插件市场签发，无需购买网站 HTTPS 证书。签名用于核对来源与文件完整性，安装前仍应检查版本、权限和审核结果。

## 下载

对外文档页：<https://www.cdnca.com/developers/plugin-signing>（`apps/www/src/content/pluginSigning.ts`）。

卖家站提供四个平台的静态二进制和 `SHA256SUMS`，均由发布签名覆盖。下载地址为

`https://developer.cdnca.com/downloads/cdnca-plugin/<文件>`，文件为 `cdnca-plugin-linux-amd64`、
`cdnca-plugin-linux-arm64`、`cdnca-plugin-darwin-arm64`、`cdnca-plugin-windows-amd64.exe`。

```sh
curl -fsSLO https://developer.cdnca.com/downloads/cdnca-plugin/cdnca-plugin-linux-amd64
curl -fsSLO https://developer.cdnca.com/downloads/cdnca-plugin/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS      # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
chmod +x cdnca-plugin-linux-amd64 && mv cdnca-plugin-linux-amd64 cdnca-plugin
```

## 1. 生成密钥

```sh
./cdnca-plugin keygen -out publisher.key
```

- 会生成 `publisher.key`（权限 0600，内容是 base64url 编码的 32 字节 Ed25519 种子），已存在的文件不会被覆盖。
- 标准输出打印公钥（base64url 编码，32 字节），在卖家站登记时填这个值。之后需要时可用
  `./cdnca-plugin pubkey -key publisher.key` 再打印一次。
- 私钥丢失后无法恢复，只能登记新公钥。请备份到受控位置，不要提交到仓库。

## 2. 申请开发者证书（卖家站 → 开发者证书）

主账号和签名人须完成个人实名认证，企业卖家还需通过企业认证。即使入驻时没有配置核验服务，签发证书仍会检查实名状态。签名人可选主账号或本团队协作者。每个签名人使用自己生成的密钥，私钥不在团队间传递。

1. 主账号发起证书申请，选择签名人，填命名空间和签名人提供的公钥，点“获取待签名内容”。
2. 签名人复制页面显示的“待签名内容（base64url）”，在自己的签名环境执行以下命令。

   ```sh
   ./cdnca-plugin sign-challenge -key publisher.key -message '<待签名内容>'
   ```

3. 主账号把签名人返回的输出粘贴到“签名（base64url）”，提交申请。挑战 15 分钟内有效，并且只能用一次。
4. 下载证书链并保存为 `publisher.pem`。其中依次包含开发者证书和签发中间证书，只含公开信息。续签也要重新完成挑战，换钥时使用新公钥。私钥泄露时立即吊销并用新密钥申请。

工具会先检查挑战的格式（`cdnca-market-publisher-key-possession/v1` 域、
公钥和 key ID 一致），不匹配时拒绝签名。只签署来自本人或团队主账号本次申请的挑战，先核对命名空间和公钥。

### 团队和证书生命周期

| 情况 | 操作和结果 |
| --- | --- |
| 首次签发 | 主账号通过一次性挑战登记公钥，签名人下载同一把公钥对应的 `publisher.pem`。由签名人账号上传，主账号不能代替另一名签名人上传。 |
| 正常续签 | 主账号选“续签证书”，原签名人用原密钥完成新挑战。下载新证书，旧证书不能用于新上传或首次发布。 |
| 正在审核或尚未发布 | 续签前先检查待发布版本。若原证书已失效，使用有效证书、未占用的新版本号重新打包，重签清单和发布证明。 |
| 已通过市场复签 | 证书正常到期或续签，已复签的原版本仍可按原复签时间验证，无需重签。修改文件必须发布新版本。 |
| 成员离开或更换签名人 | 用新签名人自己的密钥申请证书。同一把密钥续签不能转给别人。移出团队的协作者无法上传或首次发布原先待发的版本。 |
| 私钥泄露 | 主账号打开“证书详情”，核对公钥 ID，查看最近 100 条已复签记录，填写原因并吊销。该密钥下所有证书和关联市场版本一并撤销。已运行实例的处理取决于目录同步和授权状态，离线验签不会实时收到通知。 |

### 对接卖家接口

所有写请求使用卖家同源会话和独立的 `Idempotency-Key`。同一请求重试时保持原键和原内容。签发和吊销需在卖家站执行。

| 请求 | 必要信息与结果 |
| --- | --- |
| `POST /seller/v1/publisher-key-challenges` | 提交 `namespace` 和 `public_key`，取得 `challenge_id`、`message` 和 `expires_at`。将 `message` 原样传给 `sign-challenge`。 |
| `POST /seller/v1/publisher-keys` | 提交 `algorithm`、`public_key`、`challenge_id`、`challenge_signature`。为协作者签发或续签还需指定 `signer_id`，省略时为主账号。保存响应中的 `certificate.certificate_pem`。 |
| `GET /seller/v1/plugin-namespaces` | 按命名空间查看各密钥的最新证书、序号、指纹、状态和到期时间。 |
| `GET /seller/v1/publisher-signatures?key_id=…` | 按密钥查看近期市场复签记录。仅上传且未发布的版本不在此列表。 |
| `POST /seller/v1/publisher-certificates/revoke` | 由主账号提交 `key_id`、当前证书的 `serial` 和 1–500 字符的 `reason`。重复吊销同一张已吊销的当前证书不会重复撤销。 |

## 3. 签名 manifest

```sh
./cdnca-plugin sign-manifest -key publisher.key -in manifest.json -out manifest.signed.json
```

- `metadata.publisher.id` 必须是你登记过的命名空间，`integrity.key_id` 由工具按“命名空间 + 公钥”算出，
  必须是该命名空间下状态为 active 的公钥。
- 工具会覆盖原有的 `integrity` 段，写入 `algorithm=Ed25519`、`key_id`、`payload_sha256` 和 `signature`。
  签名对象是去掉 `integrity` 后的规范化 manifest（规则见 [插件供应链 §5](plugin-supply-chain.md)）。
- 签名后再改 manifest 的任何字段，签名都会失效，需要重新签名。
- manifest 只允许对象、数组和字符串，出现数字或布尔值时工具会报错（和服务端规则一致）。

清单生成后请保留原始文件。下一步签名覆盖原始字节，改动缩进、换行、编码或平台包后需要重新生成发布证明。

## 4. 签署完整制品

主题示例如下。规则包使用相同命令，将 `-content` 换成规则包文件。

```sh
./cdnca-plugin sign-release -in manifest.signed.json -schema configuration_schema.json \
  -content theme.json -cert publisher.pem -key publisher.key -out publisher-proof.json
```

本机进程插件和外部服务插件需要逐一列出全部平台包，平台名与上传表单一致。同一平台只接受一个文件，最多 16 个。页面插件省略 `-content` 和 `-package`。

```sh
./cdnca-plugin sign-release -in manifest.signed.json -schema configuration_schema.json \
  -package linux-amd64=plugin-amd64.cdncapkg -package linux-arm64=plugin-arm64.cdncapkg \
  -cert publisher.pem -key publisher.key -out publisher-proof.json
```

工具会先核对清单签名、配置与内容摘要、证书对应的私钥、命名空间及证书有效期，再绑定插件标识、版本和全部文件的 SHA-256。证明采用规范 JSON，不能再次排版。输出路径已存在时会报错。上传时，`manifest` 选择 `manifest.signed.json`，`publisher_proof` 选择 `publisher-proof.json`，其他文件与签名时相同。请勿上传 `publisher.key`。

页面插件只签署清单和配置模型。以下命令与前面的主题和平台包示例互为独立示例。

```sh
./cdnca-plugin sign-release -in manifest.signed.json -schema configuration_schema.json \
  -cert publisher.pem -key publisher.key -out publisher-proof.json
```

### 上传被拒绝时

| 错误码 | 处理方式 |
| --- | --- |
| `publisher_identity_required` | 检查主账号和签名人实名状态，以及企业认证。 |
| `publisher_proof_required` | 补交 `publisher_proof`，填写 `sign-release` 输出的原文件。 |
| `invalid_upload` | 检查重复字段、空证明、超过 32 KiB 的证明和未知字段。 |
| `publisher_proof_invalid` | 核对证书、清单、配置模型、内容和平台包是否属于同一次签名。修正文件后重新签署。 |
| `publisher_certificate_invalid` | 检查证书序号、有效期、续签和吊销状态。使用有效密钥和新证书重签。 |
| `forbidden` | 核对登录账号是否为证书绑定的签名人、是否仍有团队权限。证书管理须由主账号操作。 |
| `unavailable` | 联系运营人员核对签发服务和市场复签配置。保留原始文件和幂等键，恢复后再重试。 |

## 5. 离线验证签名

### 只校验清单和指定文件

```sh
./cdnca-plugin verify -in manifest.signed.json -pubkey '<公钥>' -schema configuration_schema.json
```

- 规则与 market-service 上传时相同（`uploadVersionTx`）：`integrity.algorithm` 为 `Ed25519`，
  `integrity.key_id` 等于“`metadata.publisher.id` + 公钥”算出的 key ID，`payload_sha256` 与规范化 manifest 一致，签名有效。
  通过时输出 `OK <插件 ID> <版本> key_id=... payload_sha256=...`，退出码 0。
- `-pubkey` 填卖家站登记过的公钥（base64url）；手边有私钥文件时也可以用 `-key publisher.key`，两者只能给一个。
- 可选 `-schema`、`-content`：核对配置结构文件、内容文件（rule_pack / theme）的 sha256 是否等于 manifest 里
  `spec.configuration_schema.sha256`、`spec.entrypoint.sha256`。
- 工具不联网，无法确认这把公钥在平台上是否仍为 active；以平台上传结果为准。

### 验证市场复签和原始文件

先从独立可信渠道取得专用根证书 `root.pem` 并核对指纹。仅使用已核验市场目录签名、序号和有效期的最新目录快照，保留原始快照 `snapshot.json`。从对应条目 `payload.plugins[].approval` 提取标准 Base64 编码的复签文件，将插件标识和版本替换为目标值。

```sh
python3 - acme.dev.theme 1.0.0 <<'PYTHON'
import base64, json, sys
with open('snapshot.json', 'rb') as src:
    entries = json.load(src)['payload']['plugins']
[item] = [p for p in entries if (p['plugin_id'], p['version']) == tuple(sys.argv[1:])]
raw = base64.b64decode(item['approval'], validate=True)
with open('approval.json', 'xb') as out:
    out.write(raw)
PYTHON
./cdnca-plugin verify-release -root root.pem -approval approval.json \
  -in manifest.signed.json -schema configuration_schema.json -content theme.json
```

按签署时的文件组合传入 `-content` 或所有 `-package`。工具核对市场复签、开发者签名、清单签名和完整文件集合。成功后显示插件标识、版本、密钥标识、市场复签时间和清单摘要。核对目标版本及发布者后，安装时仍须检查最新授权和吊销状态。独立的离线验证无法获知最近的吊销。

首次发布时市场使用复签密钥签署复签时间和完整的开发者证明，以 UTC 秒记录。此时间由市场服务提供，信任依赖复签密钥与市场时钟，未接入第三方时间戳机构。两条证书链都按该时间验证。曾在有效期内通过复签的版本可在正常到期后验证，未来时间、错误根、缺文件、额外文件和内容变化均不通过。

## 错误

工具出错时退出码为 1，并在标准错误输出原因（不会回显密钥内容）；用法错误退出码为 2。
