package com.example.gb32960.service;

import com.example.gb32960.dto.ParsedFrame;
import com.example.gb32960.dto.VerifyResponse;
import com.example.gb32960.parser.FrameParseException;
import com.example.gb32960.parser.Gb32960FrameParser;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.Arrays;
import java.util.Base64;
import org.bouncycastle.asn1.gm.GMNamedCurves;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithID;
import org.bouncycastle.crypto.signers.PlainDSAEncoding;
import org.bouncycastle.crypto.signers.SM2Signer;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.util.encoders.Hex;
import org.springframework.stereotype.Service;

/** SM2 验签服务：清洗输入 → 解析公钥 → 解析帧 → 验签 → 组装响应。 */
@Service
public class Sm2VerifyService {

  // 在静态代码块中注册 Bouncy Castle Provider（幂等）
  static {
    if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
      Security.addProvider(new BouncyCastleProvider());
    }
  }

  /** GM/T 标准默认用户 ID。 */
  public static final String DEFAULT_USER_ID = "1234567812345678";

  private static final int RS_LEN = 32;
  private static final X9ECParameters X9 = GMNamedCurves.getByName("sm2p256v1");
  private static final ECDomainParameters DOMAIN =
      new ECDomainParameters(X9.getCurve(), X9.getG(), X9.getN(), X9.getH());

  private final Gb32960FrameParser frameParser;

  public Sm2VerifyService(Gb32960FrameParser frameParser) {
    this.frameParser = frameParser;
  }

  /** 兼容旧调用：默认按文本(UTF-8)解释 userID。 */
  public VerifyResponse verify(String publicKeyBase64, String rawMessageHex, String userId) {
    return verify(publicKeyBase64, rawMessageHex, userId, "text");
  }

  /**
   * 验签。
   *
   * @param publicKeyHex    十六进制公钥
   * @param rawMessageHex   十六进制加签报文
   * @param userId          SM2 用户ID(Z值)；null/空时用默认 {@link #DEFAULT_USER_ID}
   * @param userIdFormat    userID 解释方式："hex"=十六进制解码为字节；其余(含 null)=文本 UTF-8 字节
   */
  public VerifyResponse verify(
      String publicKeyHex, String rawMessageHex, String userId, String userIdFormat) {
    // 参数校验
    if (publicKeyHex == null || publicKeyHex.trim().isEmpty()) {
      return VerifyResponse.error("E001", "公钥不能为空");
    }
    if (rawMessageHex == null || rawMessageHex.trim().isEmpty()) {
      return VerifyResponse.error("E002", "加签报文不能为空");
    }
    String effectiveUserId =
        (userId == null || userId.trim().isEmpty()) ? DEFAULT_USER_ID : userId.trim();

    // userID → 字节：hex 模式按十六进制解码（对齐生产端 HexUtil.decodeHex 约定），否则取 UTF-8 字节
    boolean userIdIsHex = "hex".equalsIgnoreCase(userIdFormat);
    byte[] userIdBytes;
    try {
      userIdBytes = userIdIsHex
          ? Hex.decode(cleanHex(effectiveUserId))
          : effectiveUserId.getBytes(StandardCharsets.UTF_8);
    } catch (Exception e) {
      return VerifyResponse.error("E003", "用户ID(HEX)解析失败：含非法字符或长度为奇数");
    }
    if (userIdBytes.length == 0) {
      return VerifyResponse.error("E003", "用户ID解析后为空");
    }

    // 1. 先解析公钥（早失败，错误信息更精准）。公钥按十六进制输入。
    ECPublicKeyParameters pubKey;
    try {
      pubKey = parsePublicKey(Hex.decode(cleanHex(publicKeyHex)));
    } catch (Exception e) {
      return VerifyResponse.error("E201", "公钥格式无法识别（应为十六进制）：" + e.getMessage());
    }

    // 2. HEX → 字节
    byte[] frameBytes;
    try {
      String cleaned = cleanHex(rawMessageHex);
      if (cleaned.length() % 2 != 0) {
        return VerifyResponse.error("E101", "报文 HEX 长度为奇数，无法解析");
      }
      frameBytes = Hex.decode(cleaned);
    } catch (Exception e) {
      return VerifyResponse.error("E101", "报文 HEX 解析失败（含非法字符）");
    }

    // 3. 解析帧
    ParsedFrame frame;
    try {
      frame = frameParser.parse(frameBytes);
    } catch (FrameParseException e) {
      return VerifyResponse.error(e.getErrorCode(), e.getMessage());
    } catch (Exception e) {
      return VerifyResponse.error("E999", "报文解析异常：" + e.getMessage());
    }

    // 4. 组装 64 字节签名（R32‖S32），R/S 归一化为 32 字节
    byte[] r32 = toFixedLength(frame.getRBytes(), RS_LEN);
    byte[] s32 = toFixedLength(frame.getSBytes(), RS_LEN);
    if (r32 == null || s32 == null) {
      return VerifyResponse.error("E202", "签名 R/S 长度异常，无法归一化为 32 字节");
    }
    byte[] signature64 = new byte[64];
    System.arraycopy(r32, 0, signature64, 0, RS_LEN);
    System.arraycopy(s32, 0, signature64, RS_LEN, RS_LEN);

    // 5. 验签
    //    实测部分厂商(如 SAIC 2025)数据单元在"待验签原文"与 TLV 签名块之间还夹了 1 个
    //    标志字节(如 0xFF)，它不参与签名。故除按解析出的原文外，再尝试"末尾去掉 1 个标志
    //    字节"的原文；哪种能过用哪种，并把被剥离的标志字节回显，便于核对协议。
    byte[] baseData = frame.getOriginalData() == null ? new byte[0] : frame.getOriginalData();
    boolean valid = false;
    int strippedFlagBytes = 0;
    try {
      for (int drop = 0; drop <= 1 && !valid; drop++) {
        if (baseData.length - drop < 0) {
          break;
        }
        byte[] cand = Arrays.copyOfRange(baseData, 0, baseData.length - drop);
        if (sm2Verify(pubKey, cand, signature64, userIdBytes)) {
          valid = true;
          strippedFlagBytes = drop;
        }
      }
    } catch (Exception e) {
      return VerifyResponse.error("E999", "验签过程异常：" + e.getMessage());
    }

    // 展示用：文本模式显示原样；hex 模式标注实际字节，便于排查
    String userIdDisplay = userIdIsHex
        ? effectiveUserId + "（HEX，实际 " + userIdBytes.length + " 字节）"
        : effectiveUserId + "（文本，实际 " + userIdBytes.length + " 字节：0x"
            + Hex.toHexString(userIdBytes).toUpperCase() + "）";

    String message;
    if (valid && strippedFlagBytes > 0) {
      String flag = Hex.toHexString(
          Arrays.copyOfRange(baseData, baseData.length - strippedFlagBytes, baseData.length))
          .toUpperCase();
      message = "验签通过（已剥离签名块前的 " + strippedFlagBytes + " 个标志字节 0x" + flag
          + "，其不参与签名）";
    } else if (valid) {
      message = "验签通过";
    } else {
      message = "验签失败：签名与原文/公钥/用户ID不匹配";
    }

    VerifyResponse resp = new VerifyResponse();
    resp.setValid(valid);
    resp.setMessage(message);
    resp.setParsed(buildParsed(frame, userIdDisplay, signature64));
    return resp;
  }

  /** 使用 SM2Signer + r‖s 定长(PlainDSAEncoding)验签。 */
  private boolean sm2Verify(
      ECPublicKeyParameters pubKey, byte[] data, byte[] signature64, byte[] userId) {
    SM2Signer signer = new SM2Signer(PlainDSAEncoding.INSTANCE);
    signer.init(false, new ParametersWithID(pubKey, userId));
    byte[] d = data == null ? new byte[0] : data;
    signer.update(d, 0, d.length);
    return signer.verifySignature(signature64);
  }

  /** 解析公钥：兼容裸 EC 点(65/64/33字节)与 X.509 SubjectPublicKeyInfo。 */
  private ECPublicKeyParameters parsePublicKey(byte[] keyBytes) {
    // 尝试1：直接按 EC 点解码(04+65B 非压缩 / 02|03+33B 压缩)
    try {
      ECPoint q = X9.getCurve().decodePoint(keyBytes);
      return new ECPublicKeyParameters(q, DOMAIN);
    } catch (Exception ignore) {
      // 继续尝试其他格式
    }
    // 尝试2：64 字节无前缀 X‖Y，补 0x04 前缀
    if (keyBytes.length == 64) {
      byte[] withPrefix = new byte[65];
      withPrefix[0] = 0x04;
      System.arraycopy(keyBytes, 0, withPrefix, 1, 64);
      ECPoint q = X9.getCurve().decodePoint(withPrefix);
      return new ECPublicKeyParameters(q, DOMAIN);
    }
    // 尝试3：X.509 SubjectPublicKeyInfo DER
    SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(keyBytes);
    byte[] pointBytes = spki.getPublicKeyData().getBytes();
    ECPoint q = X9.getCurve().decodePoint(pointBytes);
    return new ECPublicKeyParameters(q, DOMAIN);
  }

  private String cleanHex(String hex) {
    // 仅去 0x/0X 前缀与所有空白（空格/制表/换行）；其余非法字符保留，交由 Hex.decode 报错 → E101
    return hex.replaceAll("(?i)0x", "").replaceAll("\\s", "");
  }

  /** 归一化为固定长度：多则截低位，少则前补 0；无法处理返回 null。 */
  private byte[] toFixedLength(byte[] bytes, int length) {
    if (bytes == null || bytes.length == 0) {
      return null;
    }
    if (bytes.length == length) {
      return bytes;
    }
    byte[] out = new byte[length];
    if (bytes.length > length) {
      // 允许 BigInteger 前导符号字节(如 33 字节含前导0x00)，截取低位
      System.arraycopy(bytes, bytes.length - length, out, 0, length);
    } else {
      System.arraycopy(bytes, 0, out, length - bytes.length, bytes.length);
    }
    return out;
  }

  private VerifyResponse.Parsed buildParsed(ParsedFrame f, String userId, byte[] signature64) {
    VerifyResponse.Parsed p = new VerifyResponse.Parsed();
    p.setStartFlag("0x2424");
    p.setCommand(String.format("0x%02X", f.getCommand()));
    p.setResponseFlag(String.format("0x%02X", f.getResponseFlag()));
    p.setVin(f.getVin());
    p.setEncryptType(String.format("0x%02X", f.getEncryptType()));
    p.setDataUnitLength(f.getDataUnitLength());
    p.setUserId(userId);
    p.setOriginalDataHex(Hex.toHexString(
        f.getOriginalData() == null ? new byte[0] : f.getOriginalData()).toUpperCase());
    p.setSigAlg(String.format("0x%02X", f.getSigAlg()));
    p.setRHex(Hex.toHexString(f.getRBytes()).toUpperCase());
    p.setSHex(Hex.toHexString(f.getSBytes()).toUpperCase());
    p.setSignatureBase64(Base64.getEncoder().encodeToString(signature64));
    p.setBccValid(f.isBccValid());
    p.setBccExpected(String.format("0x%02X", f.getBccExpected()));
    p.setBccActual(String.format("0x%02X", f.getBccActual()));
    return p;
  }
}
