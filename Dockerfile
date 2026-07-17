# ---------- 构建阶段：JDK 8 + Gradle 7.6.4 ----------
FROM gradle:7.6.4-jdk8 AS build
WORKDIR /workspace

# 先拷贝构建脚本以利用依赖层缓存
COPY settings.gradle build.gradle ./
COPY gradle ./gradle
# 预热依赖（失败不阻断，允许离线场景）
RUN gradle --no-daemon dependencies > /dev/null 2>&1 || true

# 拷贝源码并打包（跳过测试以加快镜像构建；如需测试去掉 -x test）
COPY src ./src
RUN gradle --no-daemon clean bootJar -x test

# ---------- 运行阶段：仅 JRE 8 ----------
FROM amazoncorretto:8
WORKDIR /app
COPY --from=build /workspace/build/libs/*.jar app.jar

EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
