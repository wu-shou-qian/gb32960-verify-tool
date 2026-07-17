# GB32960 新标数据验签工具

验证车载终端(T-BOX)上报的**二进制 GB32960 新标(0x2424)加签帧**中的 SM2 数字签名。

> 报文布局依据本仓库 `gb-delivery-master` 生产代码（`DataPackage2025Util`、
> `VehicleMessage2025Builder`、`SM2Test`）校准。

## 运行

### 方式一：Gradle Wrapper（推荐，无需本机装 gradle）

```bash
cd gb32960-sign-verify
./gradlew bootRun          # 首次运行会自动下载 gradle 7.6.4 发行包
# 浏览器打开 http://localhost:8080/
```
> 需 JDK 8+。若本机默认 JDK 非 8，可显式指定：
> `JAVA_HOME=/path/to/jdk8 ./gradlew bootRun`
> 运行测试：`./gradlew test`；仅打包：`./gradlew bootJar`（产物在 `build/libs/`）。

### 方式二：Docker（多阶段构建，运行期仅 JRE 8）

```bash
cd gb32960-sign-verify
docker build -t gb32960-sign-verify .
docker run --rm -p 8080:8080 gb32960-sign-verify
# 浏览器打开 http://localhost:8080/
```

## 使用

1. **SM2 公钥**：粘贴十六进制公钥（支持 `04` 开头非压缩点 / 64字节 X‖Y 无前缀 / 压缩点 / X.509 SubjectPublicKeyInfo；可含空格、`0x` 前缀）。
2. **用户ID(Z值)**：默认 `1234567812345678`；若签名端使用芯片ID等其他值，请改为对应文本。
3. **加签报文**：粘贴十六进制报文（可含空格/换行、`0x` 前缀）。
4. 点击「验签」，查看结果与解析字段。

## 报文格式约定

```
起始符 0x24 0x24 | 命令 1B | 应答 1B | VIN 17B | 加密方式 1B | 数据单元长度 N 2B(大端)
| 数据单元 N B | BCC 1B          整帧长度 = 25 + N

数据单元 = [待验签原文] + [TLV 签名块]
TLV 签名块 = 签名算法标识(1B,SM2=0x01) + R长度(2B) + R + S长度(2B) + S
```

- **待验签原文** = 数据单元中签名块之前的字节（不含签名算法标识）
- **签名** = TLV 中的 R、S（各 32B，拼成 r‖s 定长后用 `PlainDSAEncoding` 验签）
- **BCC** = 对起始符之后、BCC 之前的所有字节逐字节异或
- 解析器优先按常规 69 字节签名块锚定，失败时从数据单元尾部回扫定位合法 TLV
- 曲线 `sm2p256v1`；SM2 用户ID 默认 `1234567812345678`

## 错误码

| 码 | 含义 |
|----|------|
| E001 | 公钥为空 |
| E002 | 报文为空 |
| E003 | 用户ID(HEX)解析失败（非法字符/奇数长度）或解析后为空 |
| E101 | HEX 解析失败（非法字符/奇数长度） |
| E102 | 起始符不是 0x2424 / 帧长不足 |
| E103 | 数据单元长度 N 与实际字节数不符 |
| E104 | 数据单元长度过短，签名信息缺失 |
| E201 | 公钥格式无法识别 |
| E202 | 签名 R/S 长度异常 |
| E301 | 无法在数据单元尾部定位 TLV 签名块 |
| E999 | 未预期异常 |

## 接口

`POST /api/verify`

请求：
```json
{ "publicKey": "十六进制公钥", "rawMessageHex": "2424...", "userId": "1234567812345678" }
```
响应：`{ valid, message, errorCode, parsed{...} }`。

## 技术栈

Java 8 · Spring Boot 2.7.18 · Thymeleaf · Bootstrap 5 · Bouncy Castle `bcprov-jdk15on:1.70` · Gradle。
