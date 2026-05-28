### CrcSaltCheck
亲爱的逆向开发者您好！这是一个用于检查 "CRCSalt" 值是否正确的非自动工具。不依赖第三方工具，需要一定的抓包基础。

### 是否可用与获取 CrcSalt ?
仅能判断 "CrcSalt" 值是否正确，具备CPU计算功能，但 MD5 有无限可能，不太可能通过计算获取出来。

### 推荐工具
Wireshark[Hex Dump] + Proxifier

### 简单展示
1. [ShaToCrcSalt.exe](Nirvana.ShaToCrcSalt/Nirvana.ShaToCrcSalt.csproj) C:\我是抓的包.txt 我是CrcSalt
2. [ShaToCrcSalt.exe](Nirvana.ShaToCrcSalt/Nirvana.ShaToCrcSalt.csproj) C:\我是抓的包.txt D39C81988069E76968CC20AA68855071
3. CrcSalt正确 ? "Sign is valid." : "Sign is invalid."
4. 用于已知 CrcSalt 时快速验证，判断 CrcSalt 是否是正确的。

### 使用教程
* 开启 Proxifier
* [A] 抓 /authentication-otp [https] 并保存为文件
* 启动 [Authentication.exe](Nirvana.Authentication/Nirvana.Authentication.csproj) C:/authentication-otp.byte
* 修改 crcsalt.txt 的 userId、token
* 开启 Wireshark
* 使用 /authserver.list 获取服务器
* 启动游戏
* ip.src == 45.253.165.190
* [B] 有一个 Len=274[16+256] 的包，复制到 initializeConnection.txt
* 启动 [CrcSalt.exe](Nirvana.CrcSalt/Nirvana.CrcSalt.csproj) C:\initializeConnection.txt
* 修改 crcsalt.txt 的 loginSeed、signContent
* ip.dst == 45.253.165.190
* [C] 有一个 Len=333[不固定] 的包，包可以直接看到版本 [1.15.22.54] 复制到 InitializeMessage.txt
* 启动 [InitializeMessage.exe](Nirvana.InitializeMessage/Nirvana.InitializeMessage.csproj) C:\InitializeMessage.txt
* 将 [InitializeMessage.exe](Nirvana.InitializeMessage/Nirvana.InitializeMessage.csproj) 的消息复制到 InitializeMessageTo.txt。注意：GameVersion、Channel、GameVersion2 等不需要 "引号"，手动删掉 "引号"。
* 启动 [SignDataToSha.exe](Nirvana.SignDataToSha/Nirvana.SignDataToSha.csproj) C:\InitializeMessageTo.txt 获取出 sign (SHA256)
* 启动 [ShaToCrcSalt.exe](Nirvana.ShaToCrcSalt/Nirvana.ShaToCrcSalt.csproj) C:\crcsalt.txt C:\InitializeMessageTo.txt D39C81988069E76968CC20AA68855071 进行对 CrcSalt 检测。

### ShaToCrcSalt 特殊用法
启动 [ShaToCrcSalt.exe](Nirvana.ShaToCrcSalt/Nirvana.ShaToCrcSalt.csproj) C:\crcsalt.txt C:\InitializeMessageTo.txt 会随机生成 CrcSalt 但计算难度过大，基本不可能计算成功。
* 每个位置 16 种，共 32 个位置：
* 第1位：16种
* 前2位：16 × 16 = 256
* 前3位：256 × 16 = 4,096
* 前4位：4,096 × 16 = 65,536
* 前5位：65,536 × 16 = 1,048,576（104万）
* 前6位：1,048,576 × 16 = 16,777,216（1677万）
* 前7位：16,777,216 × 16 = 268,435,456（2.68亿）
* 前8位：268,435,456 × 16 = 4,294,967,296（42.9亿）
* 前9位：4,294,967,296 × 16 = 68,719,476,736（687亿）
* 前10位：68,719,476,736 × 16 = 1,099,511,627,776（约1万亿）
* 略...............................

###  CrcSalt 特殊用法
启动 [CrcSalt.exe](Nirvana.CrcSalt/Nirvana.CrcSalt.csproj) aAL7yDTikIcA6VIG C:\initializeConnection.txt C:\join.txt C:\join1.txt
* 注: join.txt 是 InitializeMessage.txt 后的一或两个包。
* 此用法可以获取一个包的数据，
* `
{
  "type": "acsdkreport",
  "data": {
    "code": 200,
    "message": {
      "id": "6EB42595-939F-49D1-9D44-19AFB1980431",
      "reportID": "7a044bcbce4b4138b1c334d125b15130",
      "type": "initsdk_succ",
      "gameId": "x19",
      "info": {
        "version": "2.4.0.161787",
        "machineId": "51DB-D014-0CE4-0627-CD7C-AD66",
        "extraInfo": {
          "role_id": "848662568",
          "server": "RELEASE",
          "IsNetgame": "1",
          "GameId": "4661334467366178884",
          "GameVersion": "1.20"
        }
      }
    },
    "op": "setup"
  }
}
`

### 研发思路
根据 GenerateInitializeMessage、loginSeed、signContent 消息还原出 sign，再通过抓包 /authentication-otp 获取 UserID、UserToken 计算出 AuthId、AuthToken。最后结合下来与 BuildSign 的 sha256，相比较。

### 如何参与
如果您想为 Nirvana.CrcSaltCheck 做出贡献，或者有任何问题想要咨询，欢迎加入我们的官方QQ频道，或者在 GitHub 上提交 issue 或 pull request。

让我们一起携手，共同推动公益技术的发展！

### 商用声明

```text
您可以使用 CrcSaltCheck 做为您的商用项目，但我们不提供任何形式的担保或承诺，包括但不限于质量、性能和安全性。

详细条款请查阅 LICENSE 文件。
```

##### 开发人员
- 涅槃科技
  - 开发者: 风横
  - QQ: 3547694806
  - 邮箱: fengheng1111@126.com

### 联系方式
- 官网: https://npyyds.top/
- Gitee: https://gitee.com/newNP/crc-salt-check/
- GitHub: https://github.com/NirvanaTec/CrcSaltCheck/