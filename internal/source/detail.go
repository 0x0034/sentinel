package source

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/0x0034/sentinel/internal/model"
	"golang.org/x/net/html"
)

func (c *Client) Detail(ctx context.Context, notice model.Notice) (*model.VulnerabilityDetails, error) {
	if notice.Vulnerability == nil || !avdID.MatchString(notice.ID) || notice.Vulnerability.AVDID != notice.ID ||
		(notice.Link != aliyunOrigin+"/detail?id="+notice.ID && notice.Link != aliyunOrigin+"/vuln/"+notice.ID) {
		return nil, errors.New("invalid Aliyun detail destination")
	}
	body, err := c.Browser.Render(ctx, notice.Link)
	if err != nil {
		return nil, err
	}
	return ParseDetail(body, notice)
}

func ParseDetail(body []byte, notice model.Notice) (*model.VulnerabilityDetails, error) {
	if len(body) > 8<<20 || notice.Vulnerability == nil {
		return nil, errors.New("invalid Aliyun detail input")
	}
	root, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("invalid Aliyun detail HTML")
	}
	if heroes := byClass(root, "detail-hero"); len(heroes) != 0 {
		if len(heroes) != 1 || !catalogueDetailIdentity(heroes[0], notice) {
			return nil, errors.New("Aliyun catalogue detail identity missing or mismatched")
		}
		return parseCatalogueDetail(root)
	}
	titles, crumbs := byClass(root, "header__title__text"), byClass(root, "breadcrumbs__list")
	if !matchesDetail(titles, crumbs, notice) {
		return nil, errors.New("Aliyun detail identity missing or mismatched")
	}
	description, err := detailSection(root, "漏洞描述", true)
	if err != nil {
		return nil, err
	}
	solution, err := detailSection(root, "解决建议", true)
	if err != nil {
		return nil, err
	}
	affected, err := detailSection(root, "受影响软件情况", false)
	if err != nil {
		return nil, err
	}
	d := &model.VulnerabilityDetails{Description: boundedText(detailText(description), 8000), Solution: boundedText(detailText(solution), 8000)}
	d.AffectedSoftware, err = affectedSoftware(affected, d.Description, false)
	if err != nil {
		return nil, err
	}
	for _, header := range byClass(root, "cvss-breakdown__header") {
		heading, scores := byClass(header, "cvss-breakdown__heading"), byClass(header, "cvss-breakdown__score")
		if len(heading) != 1 || nodeText(heading[0]) != "阿里云评分" {
			continue
		}
		if len(scores) != 1 {
			return nil, errors.New("ambiguous Aliyun score")
		}
		if score := aliyunScore(scores[0]); score != nil {
			if d.AliyunScore != nil {
				return nil, errors.New("duplicate Aliyun score")
			}
			d.AliyunScore = score
		}
	}
	return d, nil
}

func matchesDetail(titles, crumbs []*html.Node, notice model.Notice) bool {
	if len(titles) != 1 || len(crumbs) != 1 || boundedText(nodeText(titles[0]), 200) != notice.Title {
		return false
	}
	for _, token := range strings.Fields(nodeText(crumbs[0])) {
		if token == notice.ID {
			return true
		}
		for _, cve := range strings.Split(notice.Vulnerability.CVEID, ", ") {
			if cveID.MatchString(cve) && token == cve {
				return true
			}
		}
	}
	return false
}

func aliyunScore(n *html.Node) *float64 {
	if score, err := strconv.ParseFloat(nodeText(n), 64); err == nil && score >= 0 && score <= 10 {
		return &score
	}
	return nil
}

var affectedMarker = regexp.MustCompile(`(?:受影响版本|影响版本|受影响软件|影响范围)\s*[：:]`)

func detailSection(root *html.Node, name string, required bool) (*html.Node, error) {
	var section *html.Node
	for _, heading := range descendants(root, "h6") {
		if nodeText(heading) != name {
			continue
		}
		if section != nil {
			return nil, errors.New("duplicate Aliyun detail section")
		}
		n := heading.NextSibling
		for n != nil && n.Type != html.ElementNode {
			n = n.NextSibling
		}
		if n == nil || n.Data != "div" {
			return nil, errors.New("Aliyun detail layout changed")
		}
		section = n
	}
	if required && section == nil {
		return nil, errors.New("Aliyun detail section missing; possible challenge or layout change")
	}
	return section, nil
}

func byClass(root *html.Node, class string) []*html.Node {
	var found []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		for _, a := range n.Attr {
			if a.Key == "class" {
				for _, value := range strings.Fields(a.Val) {
					if value == class {
						found = append(found, n)
						break
					}
				}
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
	return found
}

func detailText(root *html.Node) string {
	var text strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && (n.Data == "script" || n.Data == "style" || n.Data == "button") {
			return
		}
		block := n.Type == html.ElementNode && (n.Data == "br" || n.Data == "p" || n.Data == "div" || n.Data == "li")
		if block {
			text.WriteByte('\n')
		}
		if n.Type == html.TextNode {
			text.WriteString(n.Data)
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
		if n.Type == html.ElementNode && n.Data == "a" {
			for _, a := range n.Attr {
				if a.Key != "href" {
					continue
				}
				u, err := url.Parse(a.Val)
				if err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil && nodeText(n) != a.Val {
					text.WriteString(" (" + a.Val + ")")
				}
			}
		}
		if block {
			text.WriteByte('\n')
		}
	}
	walk(root)
	var lines []string
	for _, line := range strings.Split(text.String(), "\n") {
		if line = strings.Join(strings.Fields(line), " "); line != "" {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

func affectedSoftware(section *html.Node, description string, catalogue bool) (string, error) {
	if section == nil {
		if match := affectedMarker.FindStringIndex(description); match != nil {
			return "描述中的影响范围：\n" + boundedText(strings.TrimSpace(description[match[0]:]), 4000), nil
		}
		return "", nil
	}
	tables := descendants(section, "table")
	if len(tables) != 1 {
		return "", errors.New("affected software table missing or ambiguous")
	}
	header := "# 类型 厂商 产品 版本 影响面"
	if catalogue {
		header = "分类 厂商 产品 / 组件 影响版本"
	}
	heads := descendants(tables[0], "thead")
	if len(heads) != 1 || nodeText(heads[0]) != header {
		return "", errors.New("affected software columns changed")
	}
	bodies := descendants(tables[0], "tbody")
	if len(bodies) != 1 {
		return "", errors.New("affected software body missing")
	}
	var lines []string
	for _, row := range descendants(bodies[0], "tr") {
		cells := descendants(row, "td")
		if len(cells) == 0 && !catalogue {
			continue
		}
		if len(cells) == 1 {
			if catalogue && (attr(cells[0], "colspan") != "4" || len(byClass(row, "affected-group-row")) != 1) {
				return "", errors.New("affected product group changed")
			}
			text := detailText(cells[0])
			if text != "" {
				lines = append(lines, text)
			}
			continue
		}
		var labels []string
		switch {
		case catalogue && len(cells) == 4:
			labels = []string{"分类", "厂商", "产品 / 组件", "影响版本"}
		case !catalogue && len(cells) == 5 && attr(cells[4], "colspan") == "2":
			labels = []string{"类型", "厂商", "产品", "版本", "影响范围"}
		case !catalogue && len(cells) == 6:
			labels = []string{"类型", "厂商", "产品", "版本", "影响范围起点", "影响范围终点"}
		default:
			return "", errors.New("affected software row changed")
		}
		var fields []string
		for i, cell := range cells {
			if text := nodeText(cell); text != "" {
				fields = append(fields, labels[i]+"："+text)
			}
		}
		lines = append(lines, strings.Join(fields, "；"))
	}
	return boundedText(strings.Join(lines, "\n"), 8000), nil
}
