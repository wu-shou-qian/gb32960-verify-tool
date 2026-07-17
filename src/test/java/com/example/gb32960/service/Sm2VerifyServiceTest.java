package com.example.gb32960.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.example.gb32960.dto.VerifyResponse;
import com.example.gb32960.parser.Gb32960FrameParser;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import org.bouncycastle.asn1.gm.GMNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithID;
import org.bouncycastle.crypto.signers.PlainDSAEncoding;
import org.bouncycastle.crypto.signers.SM2Signer;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;

class Sm2VerifyServiceTest {

  private static final byte[] USER_ID = "1234567812345678".getBytes(StandardCharsets.UTF_8);
  private static final X9ECParameters X9 = GMNamedCurves.getByName("sm2p256v1");
  private static final ECDomainParameters DOMAIN =
      new ECDomainParameters(X9.getCurve(), X9.getG(), X9.getN(), X9.getH());

  private final Sm2VerifyService service = new Sm2VerifyService(new Gb32960FrameParser());

  private AsymmetricCipherKeyPair genKeyPair() {
    ECKeyPairGenerator gen = new ECKeyPairGenerator();
    gen.init(new ECKeyGenerationParameters(DOMAIN, new SecureRandom()));
    return gen.generateKeyPair();
  }

  /** 用 PlainDSAEncoding 得到 r‖s(64B) 定长签名，再拆成 R32、S32。 */
  private byte[][] sm2SignRs(ECPrivateKeyParameters priv, byte[] data, byte[] userId) {
    SM2Signer signer = new SM2Signer(PlainDSAEncoding.INSTANCE);
    signer.init(true, new ParametersWithID(priv, userId));
    signer.update(data, 0, data.length);
    try {
      byte[] sig = signer.generateSignature(); // 64B r‖s
      byte[] r = new byte[32];
      byte[] s = new byte[32];
      System.arraycopy(sig, 0, r, 0, 32);
      System.arraycopy(sig, 32, s, 0, 32);
      return new byte[][] {r, s};
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
  }

  private String publicKeyBase64(ECPublicKeyParameters pub) {
    return Base64.getEncoder().encodeToString(pub.getQ().getEncoded(false)); // 04||X||Y
  }

  private byte[] sigBlock(byte[] r, byte[] s) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(0x01);
    out.write((r.length >> 8) & 0xff);
    out.write(r.length & 0xff);
    out.write(r, 0, r.length);
    out.write((s.length >> 8) & 0xff);
    out.write(s.length & 0xff);
    out.write(s, 0, s.length);
    return out.toByteArray();
  }

  /** 组装完整 2424 帧（数据单元 = 业务数据 + TLV 签名块，BCC 覆盖起始符之后）。 */
  private byte[] buildFrame(byte[] business, byte[] sigBlock) {
    byte[] dataUnit = new byte[business.length + sigBlock.length];
    System.arraycopy(business, 0, dataUnit, 0, business.length);
    System.arraycopy(sigBlock, 0, dataUnit, business.length, sigBlock.length);
    int n = dataUnit.length;
    byte[] frame = new byte[25 + n];
    frame[0] = 0x24;
    frame[1] = 0x24;
    frame[2] = 0x01;
    frame[3] = (byte) 0xFE;
    for (int i = 0; i < 17; i++) {
      frame[4 + i] = 'A';
    }
    frame[21] = 0x01;
    frame[22] = (byte) ((n >> 8) & 0xff);
    frame[23] = (byte) (n & 0xff);
    System.arraycopy(dataUnit, 0, frame, 24, n);
    int bcc = 0;
    for (int i = 2; i < 24 + n; i++) {
      bcc ^= (frame[i] & 0xff);
    }
    frame[24 + n] = (byte) bcc;
    return frame;
  }

  @Test
  void verifyPassesForValidSignature() {
    AsymmetricCipherKeyPair kp = genKeyPair();
    ECPublicKeyParameters pub = (ECPublicKeyParameters) kp.getPublic();
    ECPrivateKeyParameters priv = (ECPrivateKeyParameters) kp.getPrivate();

    byte[] business = "HELLO-GB32960-2424".getBytes(StandardCharsets.UTF_8);
    byte[][] rs = sm2SignRs(priv, business, USER_ID);
    byte[] frame = buildFrame(business, sigBlock(rs[0], rs[1]));

    VerifyResponse resp = service.verify(publicKeyBase64(pub), Hex.toHexString(frame), null);
    assertTrue(resp.isValid(), resp.getMessage());
    assertEquals(business.length + 69, resp.getParsed().getDataUnitLength());
    assertTrue(resp.getParsed().isBccValid());
    assertEquals("1234567812345678", resp.getParsed().getUserId());
  }

  @Test
  void verifyPassesWithCustomUserId() {
    AsymmetricCipherKeyPair kp = genKeyPair();
    ECPublicKeyParameters pub = (ECPublicKeyParameters) kp.getPublic();
    ECPrivateKeyParameters priv = (ECPrivateKeyParameters) kp.getPrivate();

    byte[] customId = "CHIP-XYZ-001".getBytes(StandardCharsets.UTF_8);
    byte[] business = "BODY".getBytes(StandardCharsets.UTF_8);
    byte[][] rs = sm2SignRs(priv, business, customId);
    byte[] frame = buildFrame(business, sigBlock(rs[0], rs[1]));

    // 用默认 userId 应失败，用自定义 userId 应通过
    assertFalse(service.verify(publicKeyBase64(pub), Hex.toHexString(frame), null).isValid());
    assertTrue(service.verify(publicKeyBase64(pub), Hex.toHexString(frame), "CHIP-XYZ-001")
        .isValid());
  }

  @Test
  void verifyFailsWhenBusinessTampered() {
    AsymmetricCipherKeyPair kp = genKeyPair();
    ECPublicKeyParameters pub = (ECPublicKeyParameters) kp.getPublic();
    ECPrivateKeyParameters priv = (ECPrivateKeyParameters) kp.getPrivate();

    byte[] business = "HELLO-GB32960-2424".getBytes(StandardCharsets.UTF_8);
    byte[][] rs = sm2SignRs(priv, business, USER_ID);
    byte[] frame = buildFrame(business, sigBlock(rs[0], rs[1]));
    frame[24] ^= 0xFF; // 篡改业务数据首字节，重算 BCC 以隔离验签失败
    int n = frame.length - 25;
    int bcc = 0;
    for (int i = 2; i < 24 + n; i++) {
      bcc ^= (frame[i] & 0xff);
    }
    frame[24 + n] = (byte) bcc;

    VerifyResponse resp = service.verify(publicKeyBase64(pub), Hex.toHexString(frame), null);
    assertFalse(resp.isValid());
  }

  @Test
  void returnsErrorForEmptyPublicKey() {
    VerifyResponse resp = service.verify("  ", "2424", null);
    assertFalse(resp.isValid());
    assertEquals("E001", resp.getErrorCode());
  }

  @Test
  void returnsErrorForBadHex() {
    AsymmetricCipherKeyPair kp = genKeyPair();
    ECPublicKeyParameters pub = (ECPublicKeyParameters) kp.getPublic();
    VerifyResponse resp = service.verify(publicKeyBase64(pub), "2424ZZZ", null);
    assertFalse(resp.isValid());
    assertEquals("E101", resp.getErrorCode());
  }

  @Test
  void returnsErrorForUnparseablePublicKey() {
    VerifyResponse resp = service.verify("bm90LWEta2V5", "2424", null); // "not-a-key"
    assertFalse(resp.isValid());
    assertEquals("E201", resp.getErrorCode());
  }
}
