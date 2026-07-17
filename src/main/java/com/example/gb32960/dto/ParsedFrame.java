package com.example.gb32960.dto;

/** 二进制 GB32960 新标（0x2424）加签帧的解析结果。 */
public class ParsedFrame {

  private int command;          // 命令标识
  private int responseFlag;     // 应答标志
  private String vin;           // 唯一识别码/VIN(17字节 ASCII)
  private int encryptType;      // 数据单元加密方式
  private int dataUnitLength;   // 数据单元长度 N
  private byte[] originalData;  // 待验签原文(数据单元中签名块之前的字节)
  private int sigAlg;           // 签名算法标识(SM2=0x01)
  private byte[] rBytes;        // 签名 R(原始长度，通常32B)
  private byte[] sBytes;        // 签名 S(原始长度，通常32B)
  private boolean bccValid;     // 校验码是否吻合
  private int bccExpected;      // 报文中携带的 BCC
  private int bccActual;        // 计算得到的 BCC

  public int getCommand() { return command; }
  public void setCommand(int command) { this.command = command; }

  public int getResponseFlag() { return responseFlag; }
  public void setResponseFlag(int responseFlag) { this.responseFlag = responseFlag; }

  public String getVin() { return vin; }
  public void setVin(String vin) { this.vin = vin; }

  public int getEncryptType() { return encryptType; }
  public void setEncryptType(int encryptType) { this.encryptType = encryptType; }

  public int getDataUnitLength() { return dataUnitLength; }
  public void setDataUnitLength(int dataUnitLength) { this.dataUnitLength = dataUnitLength; }

  public byte[] getOriginalData() { return originalData; }
  public void setOriginalData(byte[] originalData) { this.originalData = originalData; }

  public int getSigAlg() { return sigAlg; }
  public void setSigAlg(int sigAlg) { this.sigAlg = sigAlg; }

  public byte[] getRBytes() { return rBytes; }
  public void setRBytes(byte[] rBytes) { this.rBytes = rBytes; }

  public byte[] getSBytes() { return sBytes; }
  public void setSBytes(byte[] sBytes) { this.sBytes = sBytes; }

  public boolean isBccValid() { return bccValid; }
  public void setBccValid(boolean bccValid) { this.bccValid = bccValid; }

  public int getBccExpected() { return bccExpected; }
  public void setBccExpected(int bccExpected) { this.bccExpected = bccExpected; }

  public int getBccActual() { return bccActual; }
  public void setBccActual(int bccActual) { this.bccActual = bccActual; }
}
