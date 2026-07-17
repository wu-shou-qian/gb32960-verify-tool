package com.example.gb32960.controller;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.gb32960.parser.Gb32960FrameParser;
import com.example.gb32960.service.Sm2VerifyService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(VerifyController.class)
@Import({Sm2VerifyService.class, Gb32960FrameParser.class})
class VerifyControllerTest {

  @Autowired private MockMvc mockMvc;

  @Test
  void indexPageIsServed() throws Exception {
    mockMvc.perform(get("/")).andExpect(status().isOk());
  }

  @Test
  void verifyReturnsErrorCodeForEmptyPublicKey() throws Exception {
    String body = "{\"publicKey\":\"\",\"rawMessageHex\":\"2424\"}";
    mockMvc
        .perform(post("/api/verify").contentType(MediaType.APPLICATION_JSON).content(body))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.valid").value(false))
        .andExpect(jsonPath("$.errorCode").value("E001"));
  }
}
