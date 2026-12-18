package source

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/0x0034/sentinel/internal/config"
)

func catalogueSample(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../testdata/aliyun-catalogue.html")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAliyunCatalogue(t *testing.T) {
	body := catalogueSample(t)
	p, err := ParseHighRiskPage([]byte(body), 35)
	if err != nil {
		t.Fatal(err)
	}
	if p.TotalPages != 35 || p.Undated != 1 || len(p.Notices) != 2 {
		t.Fatalf("unexpected last page: %+v", p)
	}
	n := p.Notices[0]
	v := n.Vulnerability
	if n.ID != "AVD-2026-10001" || v.AVDID != n.ID || v.CVEID != "CVE-2020-10001" || n.Link != "https://avd.aliyun.com/vuln/AVD-2026-10001" || n.Title != "测试漏洞 <组件>" {
		t.Fatalf("catalogue identity: %+v %+v", n, v)
	}
	if v.Type != "应用程序 CWE-79" || v.Status != "未验证" || v.DisclosureDate != "2026-12-17" || v.CVSS != nil || v.Details != nil {
		t.Fatalf("catalogue fields: %+v", v)
	}
	if v := p.Notices[1].Vulnerability; v.CVEID != "" || v.Status != "POC 已公开" || v.DisclosureDate != "" {
		t.Fatalf("non-CVE fields: %+v", v)
	}
	if _, err := ParseCVEPage([]byte(body), 35); err == nil {
		t.Fatal("CVE parser accepted high-risk catalogue")
	}
	cve := strings.Replace(body, "高危漏洞", "CVE漏洞", 1)
	p, err = ParseCVEPage([]byte(cve), 35)
	if err != nil || len(p.Notices) != 2 || p.Notices[0].Vulnerability.CVSS != nil {
		t.Fatalf("CVE catalogue failed or unlabelled score treated as CVSS: %v", err)
	}
}

func TestCatalogueWindow(t *testing.T) {
	body := strings.NewReplacer("1,022", "32", "第 35 / 35 页", "第 2 / 2 页", ">35</button>", ">2</button>").Replace(catalogueSample(t))
	start := strings.Index(body, "<tbody>") + len("<tbody>")
	end := strings.Index(body, "</tbody>")
	var rows strings.Builder
	for i := 0; i < 15; i++ {
		rows.WriteString(strings.ReplaceAll(body[start:end], "1000", fmt.Sprint(2000+i)))
	}
	first := strings.NewReplacer("第 2 /", "第 1 /", `aria-current="page">2`, `aria-current="page">1`).Replace(body[:start] + rows.String() + body[end:])
	second := body
	client := &Client{Browser: rendererFunc(func(ctx context.Context, url string) ([]byte, error) {
		switch url {
		case config.AliyunHighRiskURL + "?page=1&size=30":
			return []byte(first), nil
		case config.AliyunHighRiskURL + "?page=2&size=30":
			return []byte(second), nil
		default:
			t.Fatal("unexpected catalogue request")
			return nil, nil
		}
	})}
	sub := config.Subscription{Type: config.AliyunHighRisk}
	result, err := client.Fetch(context.Background(), sub)
	if err != nil || len(result.Notices) != 32 {
		t.Fatalf("incomplete catalogue: %d %v", len(result.Notices), err)
	}
	second = `<main class="app-main"></main>`
	result, err = client.Fetch(context.Background(), sub)
	if err == nil || !strings.Contains(err.Error(), "page 2") || len(result.Notices) != 0 {
		t.Fatalf("empty app shell exposed partial results: %d %v", len(result.Notices), err)
	}
}

func TestCatalogueRetryOnlyEmptyApp(t *testing.T) {
	const headOnly = `<html><head><title>AVD 阿里云漏洞库</title><script src="/assets/app.js"></script></head></html>`
	valid := strings.NewReplacer("1,022", "2", "第 35 / 35 页", "第 1 / 1 页", ">35</button>", ">1</button>").Replace(catalogueSample(t))
	for _, tc := range []struct {
		name, first, second string
		calls               int
		ok                  bool
	}{
		{"head only", headOnly, valid, 2, true},
		{"empty app main", `<main class="app-main"> </main>`, valid, 2, true},
		{"still empty", headOnly, headOnly, 2, false},
		{"wrong retry page", headOnly, catalogueSample(t), 2, false},
		{"challenge", `<title>AVD 阿里云漏洞库</title><body>安全验证</body>`, valid, 1, false},
		{"challenge script", `<title>AVD 阿里云漏洞库</title><body><script>location.href='/captcha'</script></body>`, valid, 1, false},
		{"unknown page", `<html><script>location.href='/captcha'</script></html>`, valid, 1, false},
		{"wrong page", catalogueSample(t), valid, 1, false},
		{"truncated", strings.Replace(valid, "共 2 条", "共 3 条", 1), valid, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := NewClient(config.Browser{PageTimeout: 45 * time.Second})
			calls := 0
			client.Browser = rendererFunc(func(ctx context.Context, url string) ([]byte, error) {
				calls++
				if calls > tc.calls || url != config.AliyunHighRiskURL+"?page=1&size=30" {
					t.Fatalf("unexpected request %d to %s", calls, url)
				}
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > 46*time.Second || time.Until(deadline) < 0 {
					t.Fatal("missing overall page deadline")
				}
				if calls == 1 {
					return []byte(tc.first), nil
				}
				return []byte(tc.second), nil
			})
			result, err := client.Fetch(context.Background(), config.Subscription{Type: config.AliyunHighRisk})
			if calls != tc.calls || (err == nil) != tc.ok || (tc.ok && len(result.Notices) != 2) || (!tc.ok && len(result.Notices) != 0) {
				t.Fatalf("calls=%d notices=%d error=%v", calls, len(result.Notices), err)
			}
		})
	}
}

func TestCatalogueCancellationStopsRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	client := &Client{Browser: rendererFunc(func(context.Context, string) ([]byte, error) {
		calls++
		cancel()
		return []byte(`<main class="app-main"></main>`), nil
	})}
	if _, err := client.Fetch(ctx, config.Subscription{Type: config.AliyunCVE}); err == nil || calls != 1 {
		t.Fatalf("canceled request was retried or accepted: calls=%d error=%v", calls, err)
	}
}

func TestRejectInvalidCatalogue(t *testing.T) {
	body := catalogueSample(t)
	for name, bad := range map[string]string{
		"wrong list":         strings.Replace(body, "高危漏洞", "CVE漏洞", 1),
		"wrong page":         strings.Replace(body, "第 35", "第 34", 1),
		"wrong active page":  strings.Replace(body, ">35</button>", ">34</button>", 1),
		"missing pagination": strings.Replace(body, "pagination-bar", "missing", 1),
		"incorrect total":    strings.Replace(body, "/ 35 页", "/ 36 页", 1),
		"truncated":          strings.Replace(body, "1,022", "1,023", 1),
		"bad count":          strings.Replace(body, "1,022", "10,22", 1),
		"duplicate count":    strings.Replace(body, "</h1>", `</h1><span class="catalogue-count">共 33 条记录</span>`, 1),
		"wrong header":       strings.Replace(body, "利用状态", "其他", 1),
		"wrong label":        strings.Replace(body, ">AVD-2026-10001<", ">AVD-2026-10002<", 1),
		"wrong title link":   strings.Replace(body, `10001">测试`, `10002">测试`, 1),
		"foreign origin":     strings.ReplaceAll(body, `href="/vuln/`, `href="https://example.com/vuln/`),
		"ambiguous id":       strings.ReplaceAll(body, `10001">`, `10001?x=1">`),
		"duplicate":          strings.ReplaceAll(body, "10002", "10001"),
		"empty shell":        `<div id="root"><main class="app-main"></main></div>`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseHighRiskPage([]byte(bad), 35); err == nil {
				t.Fatal("invalid catalogue accepted")
			}
		})
	}
}

func TestCatalogueDetail(t *testing.T) {
	p, err := ParseHighRiskPage([]byte(catalogueSample(t)), 35)
	if err != nil {
		t.Fatal(err)
	}
	n := p.Notices[0]
	data, err := os.ReadFile("../../testdata/aliyun-catalogue-detail.html")
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	client := &Client{Browser: rendererFunc(func(ctx context.Context, url string) ([]byte, error) {
		if url != "https://avd.aliyun.com/vuln/AVD-2026-10001" {
			t.Fatal("unexpected detail destination")
		}
		return data, nil
	})}
	d, err := client.Detail(context.Background(), n)
	if err != nil {
		t.Fatal(err)
	}
	if d.Description != "测试描述" || d.Solution != "安装补丁 (https://example.com/fix)\n重启服务" || d.AliyunScore == nil || *d.AliyunScore != 7.5 || n.Vulnerability.CVSS != nil {
		t.Fatalf("unexpected catalogue detail: %+v", d)
	}
	if !strings.Contains(d.AffectedSoftware, "环境组合 #1") || !strings.Contains(d.AffectedSoftware, "server") || !strings.Contains(d.AffectedSoftware, ">= 1.0, < 2.0") || strings.Contains(d.AffectedSoftware, "WAF") {
		t.Fatalf("wrong affected software: %q", d.AffectedSoftware)
	}
	for name, bad := range map[string]string{
		"wrong AVD":         strings.Replace(body, "AVD-2026-10001", "AVD-2026-10002", 1),
		"wrong breadcrumb":  strings.Replace(body, "CVE-2020-10001", "CVE-2020-10002", 1),
		"wrong title":       strings.Replace(body, "测试漏洞", "其他", 1),
		"wrong heading":     strings.Replace(body, "漏洞概述", "其他", 1),
		"wrong table":       strings.Replace(body, "影响版本", "防护产品", 1),
		"duplicate section": strings.Replace(body, `id="defense"`, `id="affected"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseDetail([]byte(bad), n); err == nil {
				t.Fatal("invalid detail accepted")
			}
		})
	}
	start := strings.Index(body, `<section class="detail-section" id="affected"`)
	end := strings.Index(body, `<section class="detail-section" id="defense"`)
	empty := body[:start] + `<section class="detail-section is-empty" id="affected"><h2>受影响产品与版本</h2><p>暂无</p></section>` + body[end:]
	empty = strings.NewReplacer(
		"阿里云评分", "CVSS评分",
		"<button>CVE-2020-10001</button>", "",
		"CVE-2020-10001", "AVD-2026-10002",
		"AVD-2026-10001", "AVD-2026-10002",
		"测试漏洞 &lt;组件&gt;", "测试供应链事件",
	).Replace(empty)
	d, err = ParseDetail([]byte(empty), p.Notices[1])
	if err != nil || d.AffectedSoftware != "" || d.AliyunScore != nil {
		t.Fatalf("unexpected empty detail fields: %+v %v", d, err)
	}
	for _, link := range []string{n.Link + "?next=/", n.Link + "#x", n.Link + "2", strings.Replace(n.Link, "avd.aliyun.com", "example.org", 1)} {
		n.Link = link
		if _, err := client.Detail(context.Background(), n); err == nil {
			t.Fatal("invalid detail link accepted")
		}
	}
}
