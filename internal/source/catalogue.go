package source

import (
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/0x0034/sentinel/internal/model"
	"golang.org/x/net/html"
)

// Request the original window explicitly. The new catalogue defaults to 20.
const cataloguePageSize = 30

var catalogueCount = regexp.MustCompile(`^共\s*(\d+|\d{1,3}(?:,\d{3})+)\s*条记录$`)
var cataloguePages = regexp.MustCompile(`第\s*(\d+)\s*/\s*(\d+)\s*页`)

func parseCatalogue(list *html.Node, expectedPage int, highRisk bool) (AliyunPage, error) {
	var page AliyunPage
	want := "CVE漏洞"
	if highRisk {
		want = "高危漏洞"
	}
	if titles := descendants(list, "h1"); len(titles) != 1 || nodeText(titles[0]) != want {
		return page, errors.New("unexpected Aliyun catalogue title")
	}
	total, expectedRows, err := cataloguePagination(list, expectedPage)
	if err != nil {
		return page, err
	}
	tables := descendants(list, "table")
	if len(tables) != 1 {
		return page, errors.New("Aliyun catalogue table missing or ambiguous")
	}
	headers := descendants(tables[0], "th")
	columns := []string{"漏洞编号 / 名称", "风险等级", "评分", "类型 / CWE", "利用状态", "云防护", "披露时间"}
	if len(headers) != len(columns) {
		return page, errors.New("Aliyun catalogue columns changed")
	}
	for i, label := range columns {
		if nodeText(headers[i]) != label {
			return page, errors.New("Aliyun catalogue columns changed")
		}
	}
	bodies := descendants(tables[0], "tbody")
	if len(bodies) != 1 {
		return page, errors.New("invalid Aliyun catalogue body")
	}
	rows := descendants(bodies[0], "tr")
	if len(rows) != expectedRows {
		return page, errors.New("Aliyun catalogue row count disagrees with pagination")
	}
	page.TotalPages = total
	seen := map[string]bool{}
	for _, row := range rows {
		cells := descendants(row, "td")
		if len(cells) != len(columns) {
			return AliyunPage{}, errors.New("incomplete Aliyun catalogue row")
		}
		n, err := catalogueIdentity(cells[0])
		if err != nil {
			return AliyunPage{}, err
		}
		if seen[n.ID] {
			return AliyunPage{}, errors.New("duplicate AVD identity")
		}
		seen[n.ID] = true
		// Neither catalogue labels the score as CVSS. Read AVSS from details only.
		v := n.Vulnerability
		v.Type = boundedText(nodeText(cells[3]), 120)
		v.Status = boundedText(nodeText(cells[4]), 120)
		page.addNotice(n, nodeText(cells[6]))
	}
	return page, nil
}

func cataloguePagination(list *html.Node, expected int) (total, rows int, err error) {
	counts, bars := byClass(list, "catalogue-count"), byClass(list, "pagination-bar")
	if len(counts) != 1 || len(bars) != 1 {
		return 0, 0, errors.New("Aliyun catalogue pagination missing or ambiguous")
	}
	count := catalogueCount.FindStringSubmatch(nodeText(counts[0]))
	markers := cataloguePages.FindAllStringSubmatch(nodeText(bars[0]), 2)
	if count == nil || len(markers) != 1 {
		return 0, 0, errors.New("invalid Aliyun catalogue pagination")
	}
	n, err := strconv.Atoi(strings.ReplaceAll(count[1], ",", ""))
	if err != nil || n < 1 {
		return 0, 0, errors.New("invalid Aliyun catalogue record count")
	}
	total = 1 + (n-1)/cataloguePageSize
	if expected < 1 || expected > total || markers[0][1] != strconv.Itoa(expected) || markers[0][2] != strconv.Itoa(total) {
		return 0, 0, errors.New("mismatched Aliyun catalogue pagination")
	}
	active := 0
	for _, button := range descendants(bars[0], "button") {
		if attr(button, "aria-current") == "page" {
			active++
			if nodeText(button) != markers[0][1] {
				return 0, 0, errors.New("inconsistent Aliyun catalogue page number")
			}
		}
	}
	if active != 1 {
		return 0, 0, errors.New("Aliyun current page missing or ambiguous")
	}
	return total, min(cataloguePageSize, n-(expected-1)*cataloguePageSize), nil
}

func catalogueIdentity(cell *html.Node) (model.Notice, error) {
	var n model.Notice
	links := descendants(cell, "a")
	if len(links) != 2 {
		return n, errors.New("Aliyun catalogue identity or title link missing")
	}
	href := attr(links[0], "href")
	id, ok := strings.CutPrefix(href, "/vuln/")
	if !ok || !avdID.MatchString(id) || attr(links[1], "href") != href {
		return n, errors.New("invalid or inconsistent Aliyun catalogue links")
	}
	label := nodeText(links[0])
	secondary := byClass(cell, "vuln-secondary-id")
	cve := ""
	if cveID.MatchString(label) && len(secondary) == 1 && nodeText(secondary[0]) == id {
		cve = label
	} else if label != id || len(secondary) != 0 {
		return n, errors.New("Aliyun catalogue labels and AVD identity disagree")
	}
	title := nodeText(links[1])
	if title == "" {
		return n, errors.New("Aliyun title missing")
	}
	v := &model.Vulnerability{AVDID: id, CVEID: titleCVE(cve + " " + title)}
	return model.Notice{ID: id, Link: aliyunOrigin + href, Title: boundedText(title, 200), Vulnerability: v}, nil
}
