package com.example.gb32960.controller;

import com.example.gb32960.dto.VerifyRequest;
import com.example.gb32960.dto.VerifyResponse;
import com.example.gb32960.service.Sm2VerifyService;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseBody;

/** 页面路由与验签 REST 接口。 */
@Controller
public class VerifyController {

  private final Sm2VerifyService verifyService;

  public VerifyController(Sm2VerifyService verifyService) {
    this.verifyService = verifyService;
  }

  /** 验签工具页面。 */
  @GetMapping("/")
  public String index() {
    return "index";
  }

  /** 验签接口。 */
  @PostMapping("/api/verify")
  @ResponseBody
  public VerifyResponse verify(@RequestBody VerifyRequest request) {
    return verifyService.verify(
        request.getPublicKey(), request.getRawMessageHex(),
        request.getUserId(), request.getUserIdFormat());
  }
}
