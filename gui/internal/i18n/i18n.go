package i18n

// Lang identifies the UI language.
type Lang int

const (
	LangZH Lang = iota
	LangEN
)

// DetectSystemLang returns LangZH for Chinese Windows UI languages and LangEN otherwise.
func DetectSystemLang(langID uint16) Lang {
	if langID&0x3FF == 0x04 {
		return LangZH
	}
	return LangEN
}

// Strings holds all concise UI labels for a language.
type Strings struct {
	WindowTitle           string
	Protocol              string
	ProtoWG               string
	ProtoMasque           string
	Generate              string
	Generating            string
	Cancel                string
	AdvClosed             string
	AdvOpen               string
	OptDNS                string
	OptMTU                string
	OptAllowedIPs         string
	OptKeepalive          string
	OptDeviceType         string
	OptLocale             string
	OptProxy              string
	Reset                 string
	MasqueEndpoint        string
	MasqueHost            string
	MasquePort            string
	MasqueNet             string
	MasqueAutoH3          string
	MasqueAutoH2          string
	MasqueNetH3           string
	MasqueNetH2           string
	LangToggle            string
	History               string
	ColIndex              string
	ColName               string
	ColProto              string
	ColExpires            string
	Format                string
	FmtWGConf             string
	FmtWGShadowrocket     string
	FmtMasqueShadowrocket string
	FmtMasqueMihomo       string
	FmtMasqueUsque        string
	Copy                  string
	Export                string
	StatusReady           string
	StatusCopied          string
	StatusExported        string
	StatusGenerating      string
	StatusGenerated       string
	StatusRateWaitFmt     string
	StatusCanceling       string
	StatusCanceled        string
	StatusErrorFmt        string
	StatusFPFmt           string
	FilterConf            string
	FilterTxt             string
	FilterYAML            string
	FilterJSON            string
}

var zhStrings = Strings{
	WindowTitle:           "WARP 配置生成器",
	Protocol:              "协议:",
	ProtoWG:               "WireGuard",
	ProtoMasque:           "MASQUE",
	Generate:              "生成",
	Generating:            "生成中...",
	Cancel:                "取消",
	AdvClosed:             "高级 ▸",
	AdvOpen:               "高级 ▾",
	OptDNS:                "DNS:",
	OptMTU:                "MTU:",
	OptAllowedIPs:         "Allowed IPs:",
	OptKeepalive:          "Keepalive:",
	OptDeviceType:         "设备类型:",
	OptLocale:             "区域:",
	OptProxy:              "代理:",
	Reset:                 "重置",
	MasqueEndpoint:        "节点:",
	MasqueHost:            "末位:",
	MasquePort:            "端口:",
	MasqueNet:             "传输:",
	MasqueAutoH3:          "自动 (API 默认)",
	MasqueAutoH2:          "自动 (162.159.198.2)",
	MasqueNetH3:           "H3 (QUIC)",
	MasqueNetH2:           "H2 (TCP 回退)",
	LangToggle:            "EN",
	History:               "历史记录",
	ColIndex:              "#",
	ColName:               "名称",
	ColProto:              "协议",
	ColExpires:            "过期日",
	Format:                "格式:",
	FmtWGConf:             "WireGuard (.conf)",
	FmtWGShadowrocket:     "Shadowrocket (wg://)",
	FmtMasqueShadowrocket: "Shadowrocket (masque://)",
	FmtMasqueMihomo:       "Clash/Mihomo (.yaml)",
	FmtMasqueUsque:        "usque (.json)",
	Copy:                  "复制",
	Export:                "导出...",
	StatusReady:           "就绪",
	StatusCopied:          "已复制",
	StatusExported:        "已导出",
	StatusGenerating:      "正在生成...",
	StatusGenerated:       "生成成功",
	StatusRateWaitFmt:     "限流冷却 %ds...",
	StatusCanceling:       "正在取消...",
	StatusCanceled:        "已取消",
	StatusErrorFmt:        "错误: %s",
	StatusFPFmt:           "指纹 #%d (%d/3)",
	FilterConf:            "WireGuard 配置 (*.conf)\x00*.conf\x00所有文件 (*.*)\x00*.*\x00\x00",
	FilterTxt:             "文本文件 (*.txt)\x00*.txt\x00所有文件 (*.*)\x00*.*\x00\x00",
	FilterYAML:            "YAML 配置 (*.yaml)\x00*.yaml\x00所有文件 (*.*)\x00*.*\x00\x00",
	FilterJSON:            "JSON 配置 (*.json)\x00*.json\x00所有文件 (*.*)\x00*.*\x00\x00",
}

var enStrings = Strings{
	WindowTitle:           "WARP Config Generator",
	Protocol:              "Protocol:",
	ProtoWG:               "WireGuard",
	ProtoMasque:           "MASQUE",
	Generate:              "Generate",
	Generating:            "Generating...",
	Cancel:                "Cancel",
	AdvClosed:             "Advanced ▸",
	AdvOpen:               "Advanced ▾",
	OptDNS:                "DNS:",
	OptMTU:                "MTU:",
	OptAllowedIPs:         "Allowed IPs:",
	OptKeepalive:          "Keepalive:",
	OptDeviceType:         "Device Type:",
	OptLocale:             "Locale:",
	OptProxy:              "Proxy:",
	Reset:                 "Reset",
	MasqueEndpoint:        "Endpoint:",
	MasqueHost:            "Host:",
	MasquePort:            "Port:",
	MasqueNet:             "Proto:",
	MasqueAutoH3:          "Auto (API Default)",
	MasqueAutoH2:          "Auto (162.159.198.2)",
	MasqueNetH3:           "H3 (QUIC)",
	MasqueNetH2:           "H2 (TCP Fallback)",
	LangToggle:            "中文",
	History:               "History",
	ColIndex:              "#",
	ColName:               "Name",
	ColProto:              "Proto",
	ColExpires:            "Expires",
	Format:                "Format:",
	FmtWGConf:             "WireGuard (.conf)",
	FmtWGShadowrocket:     "Shadowrocket (wg://)",
	FmtMasqueShadowrocket: "Shadowrocket (masque://)",
	FmtMasqueMihomo:       "Clash/Mihomo (.yaml)",
	FmtMasqueUsque:        "usque (.json)",
	Copy:                  "Copy",
	Export:                "Export...",
	StatusReady:           "Ready",
	StatusCopied:          "Copied",
	StatusExported:        "Exported",
	StatusGenerating:      "Generating...",
	StatusGenerated:       "Generated",
	StatusRateWaitFmt:     "Rate limit wait %ds...",
	StatusCanceling:       "Canceling...",
	StatusCanceled:        "Canceled",
	StatusErrorFmt:        "Error: %s",
	StatusFPFmt:           "FP #%d (%d/3)",
	FilterConf:            "WireGuard Config (*.conf)\x00*.conf\x00All Files (*.*)\x00*.*\x00\x00",
	FilterTxt:             "Text Files (*.txt)\x00*.txt\x00All Files (*.*)\x00*.*\x00\x00",
	FilterYAML:            "YAML Config (*.yaml)\x00*.yaml\x00All Files (*.*)\x00*.*\x00\x00",
	FilterJSON:            "JSON Config (*.json)\x00*.json\x00All Files (*.*)\x00*.*\x00\x00",
}

// Get returns the Strings table for the given language.
func Get(lang Lang) Strings {
	if lang == LangZH {
		return zhStrings
	}
	return enStrings
}
