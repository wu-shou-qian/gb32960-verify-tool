package com.example.gb32960.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

/** 验签响应体。 */
public class VerifyResponse {

  private boolean valid;         // 验签结果
  private String message;        // 结果说明
  private String errorCode;      // 错误码(结构/参数错误时非空)
  private Parsed parsed;         // 解析出的字段(尽力返回)

  public static VerifyResponse error(String errorCode, String message) {
    VerifyResponse r = new VerifyResponse();
    r.valid = false;
    r.errorCode = errorCode;
    r.message = message;
    return r;
  }

  public boolean isValid() { return valid; }
  public void setValid(boolean valid) { this.valid = valid; }

  public String getMessage() { return message; }
  public void setMessage(String message) { this.message = message; }

  public String getErrorCode() { return errorCode; }
  public void setErrorCode(String errorCode) { this.errorCode = errorCode; }

  public Parsed getParsed() { return parsed; }
  public void setParsed(Parsed parsed) { this.parsed = parsed; }

  /** 展示用的解析字段。 */
  public static class Parsed {
    private String startFlag;
    private String command;
    private String responseFlag;
    private String vin;
    private String encryptType;
    private int dataUnitLength;
    private String userId;
    private String originalDataHex;
    private String sigAlg;
    private String rHex;
    private String sHex;
    private String signatureBase64;
    private boolean bccValid;
    private String bccExpected;
    private String bccActual;

    public String getStartFlag() { return startFlag; }
    public void setStartFlag(String startFlag) { this.startFlag = startFlag; }
    public String getCommand() { return command; }
    public void setCommand(String command) { this.command = command; }
    public String getResponseFlag() { return responseFlag; }
    public void setResponseFlag(String responseFlag) { this.responseFlag = responseFlag; }
    public String getVin() { return vin; }
    public void setVin(String vin) { this.vin = vin; }
    public String getEncryptType() { return encryptType; }
    public void setEncryptType(String encryptType) { this.encryptType = encryptType; }
    public int getDataUnitLength() { return dataUnitLength; }
    public void setDataUnitLength(int dataUnitLength) { this.dataUnitLength = dataUnitLength; }
    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }
    public String getOriginalDataHex() { return originalDataHex; }
    public void setOriginalDataHex(String originalDataHex) { this.originalDataHex = originalDataHex; }
    public String getSigAlg() { return sigAlg; }
    public void setSigAlg(String sigAlg) { this.sigAlg = sigAlg; }
    // 显式指定 JSON 字段名：否则 Jackson 会把 getRHex() 序列化成 "RHex"（前两个字母
    // 连续大写时不做首字母小写化），前端读 p.rHex 会拿到 undefined。
    @JsonProperty("rHex")
    public String getRHex() { return rHex; }
    public void setRHex(String rHex) { this.rHex = rHex; }
    @JsonProperty("sHex")
    public String getSHex() { return sHex; }
    public void setSHex(String sHex) { this.sHex = sHex; }
    public String getSignatureBase64() { return signatureBase64; }
    public void setSignatureBase64(String signatureBase64) { this.signatureBase64 = signatureBase64; }
    public boolean isBccValid() { return bccValid; }
    public void setBccValid(boolean bccValid) { this.bccValid = bccValid; }
    public String getBccExpected() { return bccExpected; }
    public void setBccExpected(String bccExpected) { this.bccExpected = bccExpected; }
    public String getBccActual() { return bccActual; }
    public void setBccActual(String bccActual) { this.bccActual = bccActual; }
  }
}
