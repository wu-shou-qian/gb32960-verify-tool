package com.example.gb32960.parser;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.example.gb32960.dto.ParsedFrame;
import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class Gb32960FrameParserTest {

  private final Gb32960FrameParser parser = new Gb32960FrameParser();

  /** 组装 TLV 签名块：0x01 + Rlen(2B) + R + Slen(2B) + S。 */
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

  /** 组装合法 2424 帧：VIN=17个'A'，数据单元 = 业务数据 + 签名块。 */
  private byte[] buildFrame(byte[] business, byte[] sigBlock) {
    byte[] dataUnit = new byte[business.length + sigBlock.length];
    System.arraycopy(business, 0, dataUnit, 0, business.length);
    System.arraycopy(sigBlock, 0, dataUnit, business.length, sigBlock.length);
    int n = dataUnit.length;
    byte[] frame = new byte[25 + n];
    frame[0] = 0x24;
    frame[1] = 0x24;
    frame[2] = 0x01;               // 命令(车辆登入)
    frame[3] = (byte) 0xFE;        // 应答标志
    for (int i = 0; i < 17; i++) {
      frame[4 + i] = 'A';          // VIN
    }
    frame[21] = 0x01;              // 加密方式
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

  private byte[] filled(int len, int val) {
    byte[] b = new byte[len];
    Arrays.fill(b, (byte) val);
    return b;
  }

  @Test
  void parsesValidFrameWith32ByteRs() {
    byte[] business = {0x0A, 0x0B, 0x0C};
    byte[] r = filled(32, 0x11);
    byte[] s = filled(32, 0x22);
    ParsedFrame f = parser.parse(buildFrame(business, sigBlock(r, s)));

    assertEquals(0x01, f.getCommand());
    assertEquals(0xFE, f.getResponseFlag());
    assertEquals("AAAAAAAAAAAAAAAAA", f.getVin());
    assertEquals(0x01, f.getEncryptType());
    assertEquals(3 + 69, f.getDataUnitLength());
    assertArrayEquals(business, f.getOriginalData());
    assertEquals(0x01, f.getSigAlg());
    assertArrayEquals(r, f.getRBytes());
    assertArrayEquals(s, f.getSBytes());
    assertTrue(f.isBccValid());
  }

  @Test
  void parsesFrameWithNon32ByteRsViaBackscan() {
    // R/S 各 30 字节，签名块 = 65 字节，需回扫定位
    byte[] business = {0x01, 0x02, 0x03, 0x04, 0x05};
    byte[] r = filled(30, 0x33);
    byte[] s = filled(30, 0x44);
    ParsedFrame f = parser.parse(buildFrame(business, sigBlock(r, s)));
    assertArrayEquals(business, f.getOriginalData());
    assertArrayEquals(r, f.getRBytes());
    assertArrayEquals(s, f.getSBytes());
  }

  @Test
  void rejectsWrongStartFlag() {
    byte[] frame = buildFrame(new byte[] {0x0A}, sigBlock(filled(32, 1), filled(32, 2)));
    frame[0] = 0x23;
    frame[1] = 0x23; // 旧标起始符
    FrameParseException ex = assertThrows(FrameParseException.class, () -> parser.parse(frame));
    assertEquals("E102", ex.getErrorCode());
  }

  @Test
  void rejectsLengthMismatch() {
    byte[] frame = buildFrame(new byte[] {0x0A}, sigBlock(filled(32, 1), filled(32, 2)));
    byte[] truncated = Arrays.copyOf(frame, frame.length - 1); // 少一字节
    FrameParseException ex = assertThrows(FrameParseException.class, () -> parser.parse(truncated));
    assertEquals("E103", ex.getErrorCode());
  }

  @Test
  void rejectsDataUnitTooShort() {
    // N = 3 (< 最小签名块 7)
    byte[] frame = new byte[25 + 3];
    frame[0] = 0x24;
    frame[1] = 0x24;
    frame[22] = 0x00;
    frame[23] = 0x03;
    FrameParseException ex = assertThrows(FrameParseException.class, () -> parser.parse(frame));
    assertEquals("E104", ex.getErrorCode());
  }

  @Test
  void flagsBccMismatchWithoutThrowing() {
    byte[] frame = buildFrame(new byte[] {0x0A, 0x0B}, sigBlock(filled(32, 1), filled(32, 2)));
    frame[frame.length - 1] ^= 0xFF; // 破坏 BCC
    ParsedFrame f = parser.parse(frame);
    assertFalse(f.isBccValid());
  }

  @Test
  void parsesEmptyOriginalData() {
    // 数据单元恰好只有签名块，原文为空
    ParsedFrame f = parser.parse(buildFrame(new byte[0], sigBlock(filled(32, 1), filled(32, 2))));
    assertEquals(0, f.getOriginalData().length);
  }
}
