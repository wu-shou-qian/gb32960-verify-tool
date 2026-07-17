package com.example.gb32960.parser;

/** 帧解析异常，携带业务错误码（E1xx / E3xx）。 */
public class FrameParseException extends RuntimeException {

  private final String errorCode;

  public FrameParseException(String errorCode, String message) {
    super(message);
    this.errorCode = errorCode;
  }

  public String getErrorCode() {
    return errorCode;
  }
}
