package com.example.gb32960.parser;

import com.example.gb32960.dto.ParsedFrame;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.springframework.stereotype.Component;

/**
 * GB32960 新标二进制加签帧解析器。
 *
 * <p>帧布局：起始符 0x24 0x24(2) + 命令(1) + 应答(1) + VIN(17) + 加密方式(1)
 * + 数据单元长度 N(2, 大端) + 数据单元(N) + BCC(1)，整帧长度 = 25 + N。
 *
 * <p>数据单元 = [待验签原文] + [TLV 签名块]，其中：
 * <pre>签名块 = 签名算法标识(1B,SM2=0x01) + R长度(2B,大端) + R + S长度(2B,大端) + S</pre>
 * 常规 R/S 各 32 字节，签名块共 69 字节。解析器优先按 69B 锚定，失败时从数据单元
 * 尾部回扫，定位一个"恰好消费到数据单元末尾"的合法 TLV 签名块。
 */
@Component
public class Gb32960FrameParser {

  private static final int HEADER_LEN = 24;   // 起始符到数据单元长度字段结束(偏移0..23)
  private static final int SIG_ALG_SM2 = 0x01;
  private static final int RS_LEN = 32;        // 常规 R/S 定长
  private static final int NORMAL_SIG_BLOCK = 1 + 2 + RS_LEN + 2 + RS_LEN; // 69
  private static final int MIN_SIG_BLOCK = 1 + 2 + 1 + 2 + 1;              // 最小可能签名块
  private static final int MAX_RS_LEN = 66;    // R/S 长度上限(容忍前导0/略大)

  /**
   * 解析二进制帧。
   *
   * @param frame 完整帧字节
   * @return 解析结果
   * @throws FrameParseException 结构非法时抛出（错误码 E1xx / E3xx）
   */
  public ParsedFrame parse(byte[] frame) {
    // 至少要能容纳帧头 + BCC
    if (frame == null || frame.length < HEADER_LEN + 1) {
      throw new FrameParseException("E102", "报文长度不足，无法解析帧头");
    }
    // 校验起始符 0x24 0x24（新标）
    if ((frame[0] & 0xff) != 0x24 || (frame[1] & 0xff) != 0x24) {
      String seen = String.format("0x%02X%02X", frame[0] & 0xff, frame[1] & 0xff);
      String hint = (frame[0] & 0xff) == 0x23 && (frame[1] & 0xff) == 0x23
          ? "（这是 GB32960-2016 旧标起始符 0x2323，本工具处理新标 0x2424）" : "";
      throw new FrameParseException("E102", "起始符不是 0x2424，实际为 " + seen + hint);
    }

    int command = frame[2] & 0xff;
    int responseFlag = frame[3] & 0xff;
    String vin = new String(frame, 4, 17, StandardCharsets.US_ASCII);
    int encryptType = frame[21] & 0xff;
    int n = ((frame[22] & 0xff) << 8) | (frame[23] & 0xff);

    // 整帧长度必须严格等于 25 + N
    if (frame.length != HEADER_LEN + n + 1) {
      throw new FrameParseException(
          "E103",
          String.format("数据单元长度 N=%d 与实际字节数不符（期望帧长 %d，实际 %d）",
              n, HEADER_LEN + n + 1, frame.length));
    }
    // 数据单元必须能容纳最小签名块
    if (n < MIN_SIG_BLOCK) {
      throw new FrameParseException("E104", "数据单元长度 N=" + n + " 过短，签名信息缺失");
    }

    byte[] dataUnit = Arrays.copyOfRange(frame, HEADER_LEN, HEADER_LEN + n);

    // 定位签名块起点
    int sigStart = locateSignatureBlock(dataUnit);
    if (sigStart < 0) {
      throw new FrameParseException("E301", "无法在数据单元尾部定位 TLV 签名块（结构不符或 R/S 长度异常）");
    }

    int p = sigStart;
    int sigAlg = dataUnit[p] & 0xff;
    p += 1;
    int rLen = u16(dataUnit, p);
    p += 2;
    byte[] rBytes = Arrays.copyOfRange(dataUnit, p, p + rLen);
    p += rLen;
    int sLen = u16(dataUnit, p);
    p += 2;
    byte[] sBytes = Arrays.copyOfRange(dataUnit, p, p + sLen);

    byte[] originalData = Arrays.copyOfRange(dataUnit, 0, sigStart);

    // 计算 BCC：对起始符之后、BCC 之前的所有字节逐字节异或
    int bccActual = 0;
    for (int i = 2; i < HEADER_LEN + n; i++) {
      bccActual ^= (frame[i] & 0xff);
    }
    int bccExpected = frame[HEADER_LEN + n] & 0xff;

    ParsedFrame result = new ParsedFrame();
    result.setCommand(command);
    result.setResponseFlag(responseFlag);
    result.setVin(vin);
    result.setEncryptType(encryptType);
    result.setDataUnitLength(n);
    result.setOriginalData(originalData);
    result.setSigAlg(sigAlg);
    result.setRBytes(rBytes);
    result.setSBytes(sBytes);
    result.setBccExpected(bccExpected);
    result.setBccActual(bccActual);
    result.setBccValid(bccExpected == bccActual);
    return result;
  }

  /**
   * 在数据单元尾部定位 TLV 签名块起点，要求该 TLV 恰好消费到数据单元末尾。
   *
   * <p>优先按常规 69 字节锚定（0x01 + R32 + S32）；失败时从尾部回扫候选起点。
   *
   * @return 签名块起点下标；无法定位时返回 -1
   */
  private int locateSignatureBlock(byte[] du) {
    int m = du.length;
    // 优先：常规 69B 签名块
    int anchor = m - NORMAL_SIG_BLOCK;
    if (anchor >= 0 && isValidSignatureBlock(du, anchor, RS_LEN, RS_LEN)) {
      return anchor;
    }
    // 回扫：从最靠后的候选起点向前找一个恰好消费到末尾的合法 TLV
    for (int s = m - MIN_SIG_BLOCK; s >= 0; s--) {
      if ((du[s] & 0xff) != SIG_ALG_SM2) {
        continue;
      }
      if (s + 3 > m) {
        continue;
      }
      int rLen = u16(du, s + 1);
      if (rLen <= 0 || rLen > MAX_RS_LEN) {
        continue;
      }
      int rEnd = s + 3 + rLen;
      if (rEnd + 2 > m) {
        continue;
      }
      int sLen = u16(du, rEnd);
      if (sLen <= 0 || sLen > MAX_RS_LEN) {
        continue;
      }
      if (rEnd + 2 + sLen == m) {
        return s;
      }
    }
    return -1;
  }

  /** 校验以 start 起始、R/S 分别为 rLen/sLen 的 TLV 是否恰好消费到数据单元末尾。 */
  private boolean isValidSignatureBlock(byte[] du, int start, int rLen, int sLen) {
    if (start < 0 || (du[start] & 0xff) != SIG_ALG_SM2) {
      return false;
    }
    if (start + 3 + rLen + 2 + sLen != du.length) {
      return false;
    }
    return u16(du, start + 1) == rLen && u16(du, start + 3 + rLen) == sLen;
  }

  /** 读取大端无符号 16 位。 */
  private int u16(byte[] b, int off) {
    return ((b[off] & 0xff) << 8) | (b[off + 1] & 0xff);
  }
}
