package com.example.gb32960.dto;

/** 验签请求体。 */
public class VerifyRequest {

  private String publicKey;      // 十六进制编码的 SM2 公钥
  private String rawMessageHex;  // 十六进制加签报文
  private String userId;         // SM2 用户ID(Z值)，可选，缺省 1234567812345678
  private String userIdFormat;   // userID 解释方式："text"(UTF-8字节，默认) 或 "hex"(十六进制解码为字节)

  public String getPublicKey() { return publicKey; }
  public void setPublicKey(String publicKey) { this.publicKey = publicKey; }

  public String getRawMessageHex() { return rawMessageHex; }
  public void setRawMessageHex(String rawMessageHex) { this.rawMessageHex = rawMessageHex; }

  public String getUserId() { return userId; }
  public void setUserId(String userId) { this.userId = userId; }

  public String getUserIdFormat() { return userIdFormat; }
  public void setUserIdFormat(String userIdFormat) { this.userIdFormat = userIdFormat; }
}
