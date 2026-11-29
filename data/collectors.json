using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace CveMonitor
{
    public static class Collectors
    {
        static Collectors()
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)3072;
            ServicePointManager.DefaultConnectionLimit = 16;
        }

        private static string HttpGetString(string url, string acceptHeader = null, int timeoutMs = 45000)
        {
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "GET";
            req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
            req.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.Accept = string.IsNullOrEmpty(acceptHeader) ? "*/*" : acceptHeader;
            req.Headers.Add("Accept-Language", "en-US,en;q=0.9");

            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var stream = resp.GetResponseStream())
            using (var reader = new StreamReader(stream, Encoding.UTF8))
            {
                return reader.ReadToEnd();
            }
        }

        private static byte[] HttpGetBytes(string url, int timeoutMs = 60000)
        {
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "GET";
            req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
            req.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.Accept = "*/*";

            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var stream = resp.GetResponseStream())
            using (var ms = new MemoryStream())
            {
                stream.CopyTo(ms);
                return ms.ToArray();
            }
        }

        public static string NormalizeSeverity(string rawSeverity, double? cvss)
        {
            string s = (rawSeverity ?? "").Trim().ToLowerInvariant();
            if (s == "critical") return "Critical";
            if (s == "important" || s == "high") return "High";
            if (s == "moderate" || s == "medium") return "Medium";
            if (s == "low") return "Low";

            if (cvss.HasValue)
            {
                double v = cvss.Value;
                if (v >= 9.0) return "Critical";
                if (v >= 7.0) return "High";
                if (v >= 4.0) return "Medium";
                if (v > 0.0) return "Low";
            }
            return "Unknown";
        }

        private static string CleanHtmlText(string html)
        {
            if (string.IsNullOrEmpty(html)) return "";
            string noTags = Regex.Replace(html, "<[^>]+>", " ");
            string decoded = WebUtility.HtmlDecode(noTags);
            return Regex.Replace(decoded, @"\s+", " ").Trim();
        }

        // =====================================================================
        // 1. CISA Known Exploited Vulnerabilities (KEV) Catalog
        // =====================================================================
        public static Dictionary<string, Tuple<string, string>> FetchCisaKev()
        {
            var map = new Dictionary<string, Tuple<string, string>>(StringComparer.OrdinalIgnoreCase);
            string json = HttpGetString("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "application/json", 30000);
            var root = JsonHelper.AsDict(JsonHelper.Deserialize(json));
            var vulns = JsonHelper.AsList(root != null && root.ContainsKey("vulnerabilities") ? root["vulnerabilities"] : null);
            if (vulns == null) return map;

            foreach (var item in vulns)
            {
                var d = JsonHelper.AsDict(item);
                string cve = JsonHelper.GetStr(d, "cveID");
                if (string.IsNullOrEmpty(cve)) continue;
                string due = JsonHelper.GetStr(d, "dueDate");
                string action = JsonHelper.GetStr(d, "requiredAction");
                string ransomware = JsonHelper.GetStr(d, "knownRansomwareCampaignUse");
                string notes = string.IsNullOrEmpty(ransomware) ? action : ("Ransomware: " + ransomware + " | " + action);
                map[cve] = Tuple.Create(due, notes);
            }
            return map;
        }

        // =====================================================================
        // 2. Red Hat Security Data API (RHEL 7, 8, 9, 10 + OpenJDK)
        // =====================================================================
        public static List<CveRecord> FetchRedHat(int lookbackDays = 60)
        {
            string afterDate = DateTime.UtcNow.AddDays(-lookbackDays).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            var rhelMap = new Dictionary<string, CveRecord>(StringComparer.OrdinalIgnoreCase);
            var openjdkMap = new Dictionary<string, CveRecord>(StringComparer.OrdinalIgnoreCase);

            string[] versions = new[] { "7", "8", "9", "10" };
            foreach (string ver in versions)
            {
                string productParam = Uri.EscapeDataString("Red Hat Enterprise Linux " + ver);
                string url = "https://access.redhat.com/hydra/rest/securitydata/cve.json?product=" + productParam + "&after=" + afterDate + "&per_page=150&isCompressed=false";
                string json = HttpGetString(url, "application/json", 40000);
                var list = JsonHelper.AsList(JsonHelper.Deserialize(json));
                if (list == null) continue;

                foreach (var obj in list)
                {
                    var d = JsonHelper.AsDict(obj);
                    string cveId = JsonHelper.GetStr(d, "CVE");
                    if (string.IsNullOrEmpty(cveId)) continue;

                    string verLabel = "RHEL " + ver;
                    string desc = JsonHelper.GetStr(d, "bugzilla_description");
                    string sev = JsonHelper.GetStr(d, "severity");
                    double? cvss3 = JsonHelper.GetDouble(d, "cvss3_score");
                    double? cvss2 = JsonHelper.GetDouble(d, "cvss_score");
                    double? score = cvss3 ?? cvss2;
                    string vec = JsonHelper.GetStr(d, "cvss3_scoring_vector");
                    if (string.IsNullOrEmpty(vec)) vec = JsonHelper.GetStr(d, "cvss_scoring_vector");
                    string pub = JsonHelper.GetStr(d, "public_date");
                    if (pub.Length >= 10) pub = pub.Substring(0, 10);

                    var advisories = new List<string>();
                    var advList = JsonHelper.AsList(d.ContainsKey("advisories") ? d["advisories"] : null);
                    if (advList != null)
                    {
                        foreach (var a in advList)
                        {
                            string s = Convert.ToString(a, CultureInfo.InvariantCulture);
                            if (!string.IsNullOrEmpty(s)) advisories.Add(s);
                        }
                    }

                    var pkgs = new List<string>();
                    var pkgList = JsonHelper.AsList(d.ContainsKey("affected_packages") ? d["affected_packages"] : null);
                    if (pkgList != null)
                    {
                        foreach (var p in pkgList)
                        {
                            string s = Convert.ToString(p, CultureInfo.InvariantCulture);
                            if (!string.IsNullOrEmpty(s)) pkgs.Add(s);
                        }
                    }

                    string pkgSummary = pkgs.Count > 0 ? string.Join(", ", pkgs.Take(3)) : ExtractPackageFromBugzilla(desc);

                    CveRecord rec;
                    if (!rhelMap.TryGetValue(cveId, out rec))
                    {
                        rec = new CveRecord
                        {
                            Id = cveId + "|rhel",
                            CveId = cveId,
                            ProductKey = "rhel",
                            ProductName = "Red Hat Enterprise Linux",
                            Category = "OS",
                            Severity = ToTitle(sev),
                            CvssScore = score,
                            NormalizedSeverity = NormalizeSeverity(sev, score),
                            CvssVector = vec,
                            Title = string.IsNullOrEmpty(desc) ? cveId : desc,
                            Description = desc,
                            PublishedDate = pub,
                            UpdatedDate = pub,
                            SourceId = "redhat",
                            SourceName = "Red Hat Security Data API",
                            SourceUrl = "https://access.redhat.com/security/cve/" + cveId,
                            ComponentOrPackage = pkgSummary,
                            FixedVersion = advisories.Count > 0 ? advisories[0] : "See Red Hat advisory"
                        };
                        rhelMap[cveId] = rec;
                    }
                    if (!rec.Versions.Contains(verLabel)) rec.Versions.Add(verLabel);
                    foreach (var adv in advisories)
                        if (!rec.Advisories.Contains(adv)) rec.Advisories.Add(adv);

                    // Also track OpenJDK / Java packages reported on RHEL for Java/JDK coverage
                    if (IsJavaPackage(desc, pkgSummary))
                    {
                        CveRecord jRec;
                        if (!openjdkMap.TryGetValue(cveId, out jRec))
                        {
                            jRec = new CveRecord
                            {
                                Id = cveId + "|java-jdk|rh",
                                CveId = cveId,
                                ProductKey = "java-jdk",
                                ProductName = "Java / JDK",
                                Category = "Runtime",
                                Severity = ToTitle(sev),
                                CvssScore = score,
                                NormalizedSeverity = NormalizeSeverity(sev, score),
                                CvssVector = vec,
                                Title = "[OpenJDK on RHEL] " + (string.IsNullOrEmpty(desc) ? cveId : desc),
                                Description = desc,
                                PublishedDate = pub,
                                UpdatedDate = pub,
                                SourceId = "redhat",
                                SourceName = "Red Hat Security Data API (OpenJDK)",
                                SourceUrl = "https://access.redhat.com/security/cve/" + cveId,
                                ComponentOrPackage = string.IsNullOrEmpty(pkgSummary) ? "OpenJDK" : pkgSummary,
                                FixedVersion = advisories.Count > 0 ? advisories[0] : "Red Hat Errata"
                            };
                            openjdkMap[cveId] = jRec;
                        }
                        if (!jRec.Versions.Contains("OpenJDK (" + verLabel + ")"))
                            jRec.Versions.Add("OpenJDK (" + verLabel + ")");
                        foreach (var adv in advisories)
                            if (!jRec.Advisories.Contains(adv)) jRec.Advisories.Add(adv);
                    }
                }
            }

            var results = new List<CveRecord>();
            results.AddRange(rhelMap.Values);
            results.AddRange(openjdkMap.Values);
            return results;
        }

        private static bool IsJavaPackage(string desc, string pkg)
        {
            string combined = ((desc ?? "") + " " + (pkg ?? "")).ToLowerInvariant();
            return combined.Contains("openjdk") || combined.Contains("java-1.") || combined.Contains("java-11") ||
                   combined.Contains("java-17") || combined.Contains("java-21") || combined.Contains("java-25");
        }

        private static string ExtractPackageFromBugzilla(string desc)
        {
            if (string.IsNullOrEmpty(desc)) return "";
            int idx = desc.IndexOf(':');
            if (idx > 0 && idx < 45)
                return desc.Substring(0, idx).Trim();
            return "";
        }

        // =====================================================================
        // 3. Microsoft MSRC CVRF API v3.0 (Windows Server 2016 - 2025)
        // =====================================================================
        public static List<CveRecord> FetchMsrc(int recentMonths = 2)
        {
            var results = new Dictionary<string, CveRecord>(StringComparer.OrdinalIgnoreCase);

            string updatesJson = HttpGetString("https://api.msrc.microsoft.com/cvrf/v3.0/updates", "application/json", 30000);
            var updatesRoot = JsonHelper.AsDict(JsonHelper.Deserialize(updatesJson));
            var updatesList = JsonHelper.AsList(updatesRoot != null && updatesRoot.ContainsKey("value") ? updatesRoot["value"] : null);
            if (updatesList == null) return new List<CveRecord>();

            // Sort newest first by InitialReleaseDate
            var sortedUpdates = new List<IDictionary<string, object>>();
            foreach (var u in updatesList)
            {
                var d = JsonHelper.AsDict(u);
                if (d != null) sortedUpdates.Add(d);
            }
            sortedUpdates.Sort((a, b) => string.CompareOrdinal(
                JsonHelper.GetStr(b, "InitialReleaseDate"),
                JsonHelper.GetStr(a, "InitialReleaseDate")));

            var targetUpdates = sortedUpdates.Take(recentMonths).ToList();

            foreach (var upd in targetUpdates)
            {
                string releaseId = JsonHelper.GetStr(upd, "ID");
                string cvrfUrl = JsonHelper.GetStr(upd, "CvrfUrl");
                string releaseDate = JsonHelper.GetStr(upd, "InitialReleaseDate");
                if (releaseDate.Length >= 10) releaseDate = releaseDate.Substring(0, 10);
                if (string.IsNullOrEmpty(cvrfUrl)) continue;

                string docJson = HttpGetString(cvrfUrl, "application/json", 60000);
                var doc = JsonHelper.AsDict(JsonHelper.Deserialize(docJson));
                if (doc == null) continue;

                // Map ProductID -> Windows Server version bucket ("2016", "2019", "2022", "2025")
                var pidToVersion = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                var pt = JsonHelper.AsDict(doc.ContainsKey("ProductTree") ? doc["ProductTree"] : null);
                var fullProds = JsonHelper.AsList(pt != null && pt.ContainsKey("FullProductName") ? pt["FullProductName"] : null);
                if (fullProds != null)
                {
                    foreach (var fp in fullProds)
                    {
                        var pd = JsonHelper.AsDict(fp);
                        string pid = JsonHelper.GetStr(pd, "ProductID");
                        string val = JsonHelper.GetStr(pd, "Value");
                        if (string.IsNullOrEmpty(pid) || string.IsNullOrEmpty(val)) continue;

                        if (val.IndexOf("Windows Server 2016", StringComparison.OrdinalIgnoreCase) >= 0) pidToVersion[pid] = "2016";
                        else if (val.IndexOf("Windows Server 2019", StringComparison.OrdinalIgnoreCase) >= 0) pidToVersion[pid] = "2019";
                        else if (val.IndexOf("Windows Server 2022", StringComparison.OrdinalIgnoreCase) >= 0) pidToVersion[pid] = "2022";
                        else if (val.IndexOf("Windows Server 2025", StringComparison.OrdinalIgnoreCase) >= 0) pidToVersion[pid] = "2025";
                    }
                }

                var vulns = JsonHelper.AsList(doc.ContainsKey("Vulnerability") ? doc["Vulnerability"] : null);
                if (vulns == null) continue;

                foreach (var vObj in vulns)
                {
                    var v = JsonHelper.AsDict(vObj);
                    if (v == null) continue;
                    string cveId = JsonHelper.GetStr(v, "CVE");
                    if (string.IsNullOrEmpty(cveId)) continue;

                    // Check ProductStatuses Type 3 (Known Affected)
                    var matchedVersions = new HashSet<string>();
                    var matchedPids = new HashSet<string>();
                    var pStatuses = JsonHelper.AsList(v.ContainsKey("ProductStatuses") ? v["ProductStatuses"] : null);
                    if (pStatuses != null)
                    {
                        foreach (var psObj in pStatuses)
                        {
                            var ps = JsonHelper.AsDict(psObj);
                            int psType = 0;
                            if (ps != null && ps.ContainsKey("Type") && ps["Type"] != null)
                                int.TryParse(Convert.ToString(ps["Type"], CultureInfo.InvariantCulture), out psType);
                            if (psType != 3) continue;

                            var pids = JsonHelper.AsList(ps.ContainsKey("ProductID") ? ps["ProductID"] : null);
                            if (pids == null) continue;
                            foreach (var p in pids)
                            {
                                string pidStr = Convert.ToString(p, CultureInfo.InvariantCulture);
                                string wsVer;
                                if (pidToVersion.TryGetValue(pidStr, out wsVer))
                                {
                                    matchedVersions.Add("Win Server " + wsVer);
                                    matchedPids.Add(pidStr);
                                }
                            }
                        }
                    }

                    if (matchedVersions.Count == 0) continue;

                    var titleDict = JsonHelper.AsDict(v.ContainsKey("Title") ? v["Title"] : null);
                    string title = JsonHelper.GetStr(titleDict, "Value", cveId);

                    // Description from Notes (Type 2 = Description)
                    string desc = title;
                    var notes = JsonHelper.AsList(v.ContainsKey("Notes") ? v["Notes"] : null);
                    if (notes != null)
                    {
                        foreach (var nObj in notes)
                        {
                            var nd = JsonHelper.AsDict(nObj);
                            if (nd != null && JsonHelper.GetStr(nd, "Title") == "Description")
                            {
                                string nVal = CleanHtmlText(JsonHelper.GetStr(nd, "Value"));
                                if (!string.IsNullOrEmpty(nVal)) { desc = nVal; break; }
                            }
                        }
                    }

                    // CVSS Score for matched Windows Server products
                    double? maxScore = null;
                    string vector = "";
                    var scores = JsonHelper.AsList(v.ContainsKey("CVSSScoreSets") ? v["CVSSScoreSets"] : null);
                    if (scores != null)
                    {
                        foreach (var sObj in scores)
                        {
                            var sd = JsonHelper.AsDict(sObj);
                            double? bScore = JsonHelper.GetDouble(sd, "BaseScore");
                            if (bScore.HasValue && (!maxScore.HasValue || bScore.Value > maxScore.Value))
                            {
                                maxScore = bScore;
                                vector = JsonHelper.GetStr(sd, "Vector");
                            }
                        }
                    }

                    // Threats: Type 3 = Severity, Type 1 = Exploit Status, Type 0 = Impact
                    string severity = "";
                    string impact = "";
                    bool exploited = false;
                    var threats = JsonHelper.AsList(v.ContainsKey("Threats") ? v["Threats"] : null);
                    if (threats != null)
                    {
                        foreach (var tObj in threats)
                        {
                            var td = JsonHelper.AsDict(tObj);
                            if (td == null) continue;
                            int tType = -1;
                            if (td.ContainsKey("Type") && td["Type"] != null)
                                int.TryParse(Convert.ToString(td["Type"], CultureInfo.InvariantCulture), out tType);
                            var descDict = JsonHelper.AsDict(td.ContainsKey("Description") ? td["Description"] : null);
                            string tVal = JsonHelper.GetStr(descDict, "Value");

                            if (tType == 1 && tVal.IndexOf("Exploited:Yes", StringComparison.OrdinalIgnoreCase) >= 0)
                                exploited = true;

                            if (tType == 3 && string.IsNullOrEmpty(severity))
                            {
                                var tPids = JsonHelper.AsList(td.ContainsKey("ProductID") ? td["ProductID"] : null);
                                if (tPids != null)
                                {
                                    foreach (var tp in tPids)
                                    {
                                        if (matchedPids.Contains(Convert.ToString(tp, CultureInfo.InvariantCulture)))
                                        {
                                            severity = tVal;
                                            break;
                                        }
                                    }
                                }
                            }
                            if (tType == 0 && string.IsNullOrEmpty(impact))
                                impact = tVal;
                        }
                    }

                    // Remediations (KB articles)
                    var kbs = new List<string>();
                    var rems = JsonHelper.AsList(v.ContainsKey("Remediations") ? v["Remediations"] : null);
                    if (rems != null)
                    {
                        foreach (var rObj in rems)
                        {
                            var rd = JsonHelper.AsDict(rObj);
                            if (rd == null) continue;
                            var dDict = JsonHelper.AsDict(rd.ContainsKey("Description") ? rd["Description"] : null);
                            string kb = JsonHelper.GetStr(dDict, "Value");
                            if (!string.IsNullOrEmpty(kb) && Regex.IsMatch(kb, @"^\d{6,8}$") && !kbs.Contains("KB" + kb))
                                kbs.Add("KB" + kb);
                        }
                    }

                    // Revision date
                    string pubDate = releaseDate;
                    var revs = JsonHelper.AsList(v.ContainsKey("RevisionHistory") ? v["RevisionHistory"] : null);
                    if (revs != null && revs.Count > 0)
                    {
                        var firstRev = JsonHelper.AsDict(revs[0]);
                        string rd = JsonHelper.GetStr(firstRev, "Date");
                        if (rd.Length >= 10) pubDate = rd.Substring(0, 10);
                    }

                    CveRecord existing;
                    if (!results.TryGetValue(cveId, out existing))
                    {
                        existing = new CveRecord
                        {
                            Id = cveId + "|windows-server",
                            CveId = cveId,
                            ProductKey = "windows-server",
                            ProductName = "Windows Server",
                            Category = "OS",
                            Severity = string.IsNullOrEmpty(severity) ? NormalizeSeverity("", maxScore) : severity,
                            NormalizedSeverity = NormalizeSeverity(severity, maxScore),
                            CvssScore = maxScore,
                            CvssVector = vector,
                            Title = title,
                            Description = desc,
                            PublishedDate = pubDate,
                            UpdatedDate = releaseDate,
                            SourceId = "msrc",
                            SourceName = "Microsoft MSRC CVRF API v3.0",
                            SourceUrl = "https://msrc.microsoft.com/update-guide/vulnerability/" + cveId,
                            ComponentOrPackage = string.IsNullOrEmpty(impact) ? "Windows Server Core/OS" : impact,
                            FixedVersion = kbs.Count > 0 ? string.Join(", ", kbs.Take(4)) : releaseId,
                            VendorExploited = exploited
                        };
                        existing.Advisories.Add(releaseId);
                        foreach (var kb in kbs.Take(4)) existing.Advisories.Add(kb);
                        results[cveId] = existing;
                    }
                    foreach (var ver in matchedVersions)
                        if (!existing.Versions.Contains(ver)) existing.Versions.Add(ver);
                    if (exploited) existing.VendorExploited = true;
                }
            }

            return results.Values.OrderByDescending(x => x.PublishedDate).ToList();
        }

        // =====================================================================
        // 4. Oracle CSAF RSS + CSAF 2.0 JSON (Solaris 11.4, Database, WebLogic, Java/JDK)
        // =====================================================================
        public static List<CveRecord> FetchOracleCsaf()
        {
            var results = new Dictionary<string, CveRecord>(StringComparer.OrdinalIgnoreCase);

            string rssXml = HttpGetString("https://www.oracle.com/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml", null, 30000);
            var doc = new XmlDocument();
            doc.LoadXml(rssXml);

            var items = doc.SelectNodes("//item");
            if (items == null) return new List<CveRecord>();

            // Collect latest quarterly CPU (contains Solaris, DB, WebLogic, Java) + latest 4 CSPUs/Security Alerts
            var feedUrls = new List<Tuple<string, string, string>>();
            bool gotQuarterlyCpu = false;
            int extraCount = 0;

            foreach (XmlNode item in items)
            {
                string title = item["title"] != null ? item["title"].InnerText.Trim() : "";
                string link = item["link"] != null ? item["link"].InnerText.Trim() : "";
                string pub = item["pubDate"] != null ? item["pubDate"].InnerText.Trim() : "";
                if (string.IsNullOrEmpty(link) || !link.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) continue;

                bool isQuarterlyCpu = title.IndexOf("Critical Patch Update", StringComparison.OrdinalIgnoreCase) >= 0 &&
                                      title.IndexOf("Critical Security Patch Update", StringComparison.OrdinalIgnoreCase) < 0;

                if (isQuarterlyCpu && !gotQuarterlyCpu)
                {
                    feedUrls.Add(Tuple.Create(title, link, ParseRssDate(pub)));
                    gotQuarterlyCpu = true;
                }
                else if (extraCount < 4)
                {
                    feedUrls.Add(Tuple.Create(title, link, ParseRssDate(pub)));
                    extraCount++;
                }

                if (gotQuarterlyCpu && extraCount >= 4) break;
            }

            foreach (var feed in feedUrls)
            {
                string advisoryTitle = feed.Item1;
                string csafUrl = feed.Item2;
                string pubDate = feed.Item3;

                string csafJson;
                try { csafJson = HttpGetString(csafUrl, "application/json", 60000); }
                catch { continue; }

                var root = JsonHelper.AsDict(JsonHelper.Deserialize(csafJson));
                if (root == null) continue;

                // Extract tracking date & ID
                var docMeta = JsonHelper.AsDict(root.ContainsKey("document") ? root["document"] : null);
                string trackingId = "";
                if (docMeta != null)
                {
                    var tracking = JsonHelper.AsDict(docMeta.ContainsKey("tracking") ? docMeta["tracking"] : null);
                    if (tracking != null)
                    {
                        trackingId = JsonHelper.GetStr(tracking, "id");
                        string initDate = JsonHelper.GetStr(tracking, "initial_release_date");
                        if (initDate.Length >= 10) pubDate = initDate.Substring(0, 10);
                    }
                }

                // Walk product_tree.branches -> map product_id -> product name
                var prodNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                var pTree = JsonHelper.AsDict(root.ContainsKey("product_tree") ? root["product_tree"] : null);
                if (pTree != null && pTree.ContainsKey("branches"))
                    WalkCsafBranches(JsonHelper.AsList(pTree["branches"]), prodNames);

                var vulns = JsonHelper.AsList(root.ContainsKey("vulnerabilities") ? root["vulnerabilities"] : null);
                if (vulns == null) continue;

                foreach (var vObj in vulns)
                {
                    var v = JsonHelper.AsDict(vObj);
                    if (v == null) continue;
                    string cveId = JsonHelper.GetStr(v, "cve");
                    if (string.IsNullOrEmpty(cveId)) continue;

                    var prodStatus = JsonHelper.AsDict(v.ContainsKey("product_status") ? v["product_status"] : null);
                    var affected = JsonHelper.AsList(prodStatus != null && prodStatus.ContainsKey("known_affected") ? prodStatus["known_affected"] : null);
                    if (affected == null || affected.Count == 0) continue;

                    // Group affected product IDs by our 4 Oracle target keys
                    var bucketVersions = new Dictionary<string, List<string>>();
                    foreach (var pidObj in affected)
                    {
                        string pid = Convert.ToString(pidObj, CultureInfo.InvariantCulture);
                        string pName;
                        if (!prodNames.TryGetValue(pid, out pName)) pName = pid;

                        string targetKey = ClassifyOracleProduct(pName);
                        if (targetKey == null) continue;

                        List<string> list;
                        if (!bucketVersions.TryGetValue(targetKey, out list))
                        {
                            list = new List<string>();
                            bucketVersions[targetKey] = list;
                        }
                        string shortVer = ShortenOracleProductName(targetKey, pName);
                        if (!list.Contains(shortVer)) list.Add(shortVer);
                    }

                    if (bucketVersions.Count == 0) continue;

                    // Description
                    string desc = "";
                    var notes = JsonHelper.AsList(v.ContainsKey("notes") ? v["notes"] : null);
                    if (notes != null)
                    {
                        foreach (var nObj in notes)
                        {
                            var nd = JsonHelper.AsDict(nObj);
                            if (nd != null && JsonHelper.GetStr(nd, "category") == "description")
                            {
                                desc = JsonHelper.GetStr(nd, "text");
                                if (!string.IsNullOrEmpty(desc)) break;
                            }
                        }
                    }

                    // CVSS v3 score
                    double? score = null;
                    string sev = "";
                    string vector = "";
                    var scores = JsonHelper.AsList(v.ContainsKey("scores") ? v["scores"] : null);
                    if (scores != null)
                    {
                        foreach (var sObj in scores)
                        {
                            var sd = JsonHelper.AsDict(sObj);
                            var cv3 = JsonHelper.AsDict(sd != null && sd.ContainsKey("cvss_v3") ? sd["cvss_v3"] : null);
                            if (cv3 != null)
                            {
                                double? bs = JsonHelper.GetDouble(cv3, "baseScore");
                                if (bs.HasValue && (!score.HasValue || bs.Value > score.Value))
                                {
                                    score = bs;
                                    sev = JsonHelper.GetStr(cv3, "baseSeverity");
                                    vector = JsonHelper.GetStr(cv3, "vectorString");
                                }
                            }
                        }
                    }

                    // Remediation URL
                    string remUrl = csafUrl;
                    var rems = JsonHelper.AsList(v.ContainsKey("remediations") ? v["remediations"] : null);
                    if (rems != null && rems.Count > 0)
                    {
                        var rd = JsonHelper.AsDict(rems[0]);
                        string u = JsonHelper.GetStr(rd, "url");
                        if (!string.IsNullOrEmpty(u)) remUrl = u;
                    }

                    foreach (var kvp in bucketVersions)
                    {
                        string key = kvp.Key;
                        string compositeId = cveId + "|" + key;
                        CveRecord rec;
                        if (!results.TryGetValue(compositeId, out rec))
                        {
                            string pDisplay, cat;
                            GetProductMeta(key, out pDisplay, out cat);
                            rec = new CveRecord
                            {
                                Id = compositeId,
                                CveId = cveId,
                                ProductKey = key,
                                ProductName = pDisplay,
                                Category = cat,
                                Severity = ToTitle(sev),
                                NormalizedSeverity = NormalizeSeverity(sev, score),
                                CvssScore = score,
                                CvssVector = vector,
                                Title = ExtractOracleComponentTitle(desc, pDisplay, cveId),
                                Description = desc,
                                PublishedDate = pubDate,
                                UpdatedDate = pubDate,
                                SourceId = "oracle-csaf",
                                SourceName = "Oracle Official Security Alerts (CSAF)",
                                SourceUrl = remUrl,
                                ComponentOrPackage = ExtractOracleComponent(desc, pDisplay),
                                FixedVersion = string.IsNullOrEmpty(trackingId) ? advisoryTitle : trackingId
                            };
                            if (!string.IsNullOrEmpty(trackingId)) rec.Advisories.Add(trackingId);
                            results[compositeId] = rec;
                        }
                        foreach (var ver in kvp.Value)
                            if (!rec.Versions.Contains(ver)) rec.Versions.Add(ver);
                    }
                }
            }

            return results.Values.OrderByDescending(x => x.PublishedDate).ThenByDescending(x => x.CvssScore ?? 0).ToList();
        }

        private static void WalkCsafBranches(IList branches, Dictionary<string, string> prodNames)
        {
            if (branches == null) return;
            foreach (var bObj in branches)
            {
                var b = JsonHelper.AsDict(bObj);
                if (b == null) continue;
                var prod = JsonHelper.AsDict(b.ContainsKey("product") ? b["product"] : null);
                if (prod != null)
                {
                    string pid = JsonHelper.GetStr(prod, "product_id");
                    string name = JsonHelper.GetStr(prod, "name");
                    if (!string.IsNullOrEmpty(pid) && !string.IsNullOrEmpty(name))
                        prodNames[pid] = name;
                }
                if (b.ContainsKey("branches"))
                    WalkCsafBranches(JsonHelper.AsList(b["branches"]), prodNames);
            }
        }

        private static string ClassifyOracleProduct(string productName)
        {
            if (string.IsNullOrEmpty(productName)) return null;
            string low = productName.ToLowerInvariant();
            if (low.Contains("solaris") && low.Contains("11.4")) return "solaris";
            if (low.Contains("oracle database server") || (low.StartsWith("oracle database") && !low.Contains("enterprise manager"))) return "oracle-db";
            if (low.Contains("weblogic server")) return "weblogic";
            if (low.Contains("oracle java se") || low.Contains("graalvm for jdk") || low.Contains("oracle jdk")) return "java-jdk";
            return null;
        }

        private static string ShortenOracleProductName(string key, string name)
        {
            if (key == "solaris") return "Solaris 11.4";
            var m = Regex.Match(name, @"Version\s+([0-9][0-9A-Za-z._-]+)");
            if (m.Success)
            {
                if (key == "oracle-db") return "Oracle DB " + m.Groups[1].Value;
                if (key == "weblogic") return "WebLogic " + m.Groups[1].Value;
                if (key == "java-jdk") return (name.IndexOf("GraalVM", StringComparison.OrdinalIgnoreCase) >= 0 ? "GraalVM " : "Java SE ") + m.Groups[1].Value;
            }
            return name;
        }

        private static void GetProductMeta(string key, out string name, out string cat)
        {
            switch (key)
            {
                case "solaris": name = "Oracle Solaris 11.4"; cat = "OS"; break;
                case "oracle-db": name = "Oracle Database"; cat = "Database"; break;
                case "weblogic": name = "Oracle WebLogic Server"; cat = "Middleware"; break;
                case "java-jdk": name = "Java / JDK"; cat = "Runtime"; break;
                default: name = key; cat = "Other"; break;
            }
        }

        private static string ExtractOracleComponentTitle(string desc, string fallbackProduct, string cveId)
        {
            if (string.IsNullOrEmpty(desc)) return fallbackProduct + " (" + cveId + ")";
            int dot = desc.IndexOf(". ");
            string first = dot > 15 && dot < 180 ? desc.Substring(0, dot) : (desc.Length > 150 ? desc.Substring(0, 147) + "..." : desc);
            return first;
        }

        private static string ExtractOracleComponent(string desc, string fallback)
        {
            if (string.IsNullOrEmpty(desc)) return fallback;
            var m = Regex.Match(desc, @"\(component:\s*([^)]+)\)");
            return m.Success ? m.Groups[1].Value.Trim() : fallback;
        }

        // =====================================================================
        // 5. Oracle Linux OVAL XML.BZ2 (Oracle Linux 8 & 9)
        // =====================================================================
        public static List<CveRecord> FetchOracleLinux(int maxAdvisories = 250)
        {
            var results = new Dictionary<string, CveRecord>(StringComparer.OrdinalIgnoreCase);
            int currentYear = DateTime.UtcNow.Year;
            string ovalUrl = "https://linux.oracle.com/security/oval/com.oracle.elsa-" + currentYear + ".xml.bz2";

            byte[] bz2 = HttpGetBytes(ovalUrl, 60000);
            byte[] xmlBytes = BZip2Decompressor.Decompress(bz2);

            var allParsed = new List<CveRecord>();
            using (var ms = new MemoryStream(xmlBytes))
            using (var xr = XmlReader.Create(ms, new XmlReaderSettings { IgnoreWhitespace = true, DtdProcessing = DtdProcessing.Ignore }))
            {
                while (xr.ReadToFollowing("definition"))
                {
                    using (var sub = xr.ReadSubtree())
                    {
                        string title = "";
                        string desc = "";
                        string severity = "";
                        string issued = "";
                        var platforms = new HashSet<string>();
                        var elsas = new List<string>();
                        string elsaUrl = "https://linux.oracle.com/security/";
                        var cves = new List<string>();

                        while (sub.Read())
                        {
                            if (sub.NodeType != XmlNodeType.Element) continue;
                            string local = sub.LocalName;
                            if (local == "title") title = sub.ReadElementContentAsString().Trim();
                            else if (local == "description") desc = sub.ReadElementContentAsString().Trim();
                            else if (local == "platform")
                            {
                                string p = sub.ReadElementContentAsString().Trim();
                                if (p.IndexOf("Oracle Linux 8", StringComparison.OrdinalIgnoreCase) >= 0) platforms.Add("OL 8");
                                else if (p.IndexOf("Oracle Linux 9", StringComparison.OrdinalIgnoreCase) >= 0) platforms.Add("OL 9");
                            }
                            else if (local == "severity") severity = sub.ReadElementContentAsString().Trim();
                            else if (local == "issued")
                            {
                                string dAttr = sub.GetAttribute("date");
                                if (!string.IsNullOrEmpty(dAttr)) issued = dAttr;
                            }
                            else if (local == "reference")
                            {
                                string src = sub.GetAttribute("source");
                                string refId = sub.GetAttribute("ref_id");
                                string refUrl = sub.GetAttribute("ref_url");
                                if (string.Equals(src, "ELSA", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(refId))
                                {
                                    if (!elsas.Contains(refId)) elsas.Add(refId);
                                    if (!string.IsNullOrEmpty(refUrl)) elsaUrl = refUrl;
                                }
                                else if (string.Equals(src, "CVE", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(refId))
                                {
                                    if (!cves.Contains(refId)) cves.Add(refId);
                                }
                            }
                        }

                        if (platforms.Count == 0 || cves.Count == 0) continue;

                        if (string.IsNullOrEmpty(severity))
                        {
                            var sm = Regex.Match(title, @"\((critical|important|moderate|low)\)", RegexOptions.IgnoreCase);
                            if (sm.Success) severity = sm.Groups[1].Value;
                        }
                        if (string.IsNullOrEmpty(issued)) issued = currentYear + "-01-01";
                        if (issued.Length >= 10) issued = issued.Substring(0, 10);

                        foreach (string cveId in cves)
                        {
                            CveRecord rec;
                            if (!results.TryGetValue(cveId, out rec))
                            {
                                rec = new CveRecord
                                {
                                    Id = cveId + "|oracle-linux",
                                    CveId = cveId,
                                    ProductKey = "oracle-linux",
                                    ProductName = "Oracle Linux",
                                    Category = "OS",
                                    Severity = ToTitle(severity),
                                    NormalizedSeverity = NormalizeSeverity(severity, null),
                                    Title = string.IsNullOrEmpty(title) ? cveId : title,
                                    Description = string.IsNullOrEmpty(desc) ? title : (desc.Length > 500 ? desc.Substring(0, 497) + "..." : desc),
                                    PublishedDate = issued,
                                    UpdatedDate = issued,
                                    SourceId = "oracle-linux",
                                    SourceName = "Oracle Linux OVAL (linux.oracle.com)",
                                    SourceUrl = elsaUrl,
                                    ComponentOrPackage = ExtractElsaPackage(title),
                                    FixedVersion = elsas.Count > 0 ? elsas[0] : "ELSA Errata"
                                };
                                results[cveId] = rec;
                            }
                            foreach (var pl in platforms)
                                if (!rec.Versions.Contains(pl)) rec.Versions.Add(pl);
                            foreach (var el in elsas)
                                if (!rec.Advisories.Contains(el)) rec.Advisories.Add(el);
                        }
                    }
                }
            }

            return results.Values
                .OrderByDescending(x => x.PublishedDate)
                .ThenByDescending(x => x.CveId)
                .Take(maxAdvisories)
                .ToList();
        }

        private static string ExtractElsaPackage(string title)
        {
            if (string.IsNullOrEmpty(title)) return "Oracle Linux Package";
            var m = Regex.Match(title, @"ELSA-\d+-\d+:\s*([^\s]+)");
            if (m.Success) return m.Groups[1].Value.Trim();
            return "Oracle Linux Package";
        }

        // =====================================================================
        // 6. PostgreSQL Official Security Table (www.postgresql.org/support/security/)
        // =====================================================================
        public static List<CveRecord> FetchPostgreSql()
        {
            var results = new List<CveRecord>();
            string html = HttpGetString("https://www.postgresql.org/support/security/", null, 30000);

            var tbodyMatch = Regex.Match(html, @"<table[^>]*class=""table[^""]*""[^>]*>[\s\S]*?<tbody>([\s\S]*?)</tbody>", RegexOptions.IgnoreCase);
            if (!tbodyMatch.Success) return results;

            var rowMatches = Regex.Matches(tbodyMatch.Groups[1].Value, @"<tr>([\s\S]*?)</tr>", RegexOptions.IgnoreCase);
            var annDateCache = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            foreach (Match rm in rowMatches)
            {
                var tdMatches = Regex.Matches(rm.Groups[1].Value, @"<td[^>]*>([\s\S]*?)</td>", RegexOptions.IgnoreCase);
                if (tdMatches.Count < 5) continue;

                string colRef = tdMatches[0].Groups[1].Value;
                string colAffected = CleanHtmlText(tdMatches[1].Groups[1].Value);
                string colFixed = CleanHtmlText(tdMatches[2].Groups[1].Value);
                string colCompCvss = tdMatches[3].Groups[1].Value;
                string colDesc = CleanHtmlText(tdMatches[4].Groups[1].Value.Replace("more details", ""));

                var cveMatch = Regex.Match(colRef, @"CVE-\d{4}-\d+");
                if (!cveMatch.Success) continue;
                string cveId = cveMatch.Value;

                string advUrl = "https://www.postgresql.org/support/security/" + cveId + "/";
                var annMatch = Regex.Match(colRef, @"href=""(/about/news/[^""]+)""");
                string annUrl = annMatch.Success ? "https://www.postgresql.org" + annMatch.Groups[1].Value : "";

                // Component & CVSS score/vector
                var vecMatch = Regex.Match(colCompCvss, @"AV:[A-Z]/AC:[A-Z]/PR:[A-Z]/UI:[A-Z]/S:[A-Z]/C:[A-Z]/I:[A-Z]/A:[A-Z]");
                string vector = vecMatch.Success ? "CVSS:3.1/" + vecMatch.Value : "";

                double? score = null;
                var scoreMatch = Regex.Match(colCompCvss, @">(\d+\.\d+)</a>");
                if (scoreMatch.Success)
                {
                    double parsed;
                    if (double.TryParse(scoreMatch.Groups[1].Value, NumberStyles.Any, CultureInfo.InvariantCulture, out parsed))
                        score = parsed;
                }

                string component = CleanHtmlText(Regex.Split(colCompCvss, @"<br\s*/?>", RegexOptions.IgnoreCase)[0]);

                string cveYear = cveId.Substring(4, 4);
                string pubDate = cveYear + "-01-01";
                if (!string.IsNullOrEmpty(annUrl))
                {
                    string cachedDate;
                    if (annDateCache.TryGetValue(annUrl, out cachedDate))
                    {
                        pubDate = cachedDate;
                    }
                    else if (annDateCache.Count < 8)
                    {
                        try
                        {
                            string annHtml = HttpGetString(annUrl, null, 12000);
                            var dm = Regex.Match(annHtml, @"<p[^>]*class=""news-date""[^>]*>([^<]+)</p>|(\d{4}-\d{2}-\d{2})");
                            DateTime dt;
                            string rawD = dm.Groups[1].Success ? CleanHtmlText(dm.Groups[1].Value) : dm.Groups[2].Value;
                            if (!string.IsNullOrEmpty(rawD) && DateTime.TryParse(rawD, CultureInfo.InvariantCulture, DateTimeStyles.None, out dt))
                                pubDate = dt.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                        }
                        catch { }
                        annDateCache[annUrl] = pubDate;
                    }
                }

                var versions = new List<string>();
                if (!string.IsNullOrEmpty(colAffected))
                {
                    foreach (var part in colAffected.Split(','))
                    {
                        string t = part.Trim();
                        if (!string.IsNullOrEmpty(t)) versions.Add("PG " + t);
                    }
                }

                string normSev = NormalizeSeverity("", score);
                results.Add(new CveRecord
                {
                    Id = cveId + "|postgresql",
                    CveId = cveId,
                    ProductKey = "postgresql",
                    ProductName = "PostgreSQL",
                    Category = "Database",
                    Versions = versions,
                    Severity = normSev,
                    NormalizedSeverity = normSev,
                    CvssScore = score,
                    CvssVector = vector,
                    Title = colDesc,
                    Description = colDesc,
                    PublishedDate = pubDate,
                    UpdatedDate = pubDate,
                    SourceId = "postgresql",
                    SourceName = "PostgreSQL Security Information",
                    SourceUrl = advUrl,
                    Advisories = new List<string> { cveId },
                    ComponentOrPackage = component,
                    FixedVersion = string.IsNullOrEmpty(colFixed) ? "See announcement" : "Fixed in " + colFixed
                });
            }
            return results;
        }

        // =====================================================================
        // 7. On-Demand CVE Enrichment (NVD 2.0 + Red Hat Detail)
        // =====================================================================
        public static Dictionary<string, object> EnrichCve(string cveId)
        {
            var payload = new Dictionary<string, object>();
            payload["cveId"] = cveId;

            try
            {
                string nvdUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + Uri.EscapeDataString(cveId);
                string nvdJson = HttpGetString(nvdUrl, "application/json", 20000);
                var root = JsonHelper.AsDict(JsonHelper.Deserialize(nvdJson));
                var vulns = JsonHelper.AsList(root != null && root.ContainsKey("vulnerabilities") ? root["vulnerabilities"] : null);
                if (vulns != null && vulns.Count > 0)
                {
                    var item = JsonHelper.AsDict(vulns[0]);
                    var cveObj = JsonHelper.AsDict(item != null && item.ContainsKey("cve") ? item["cve"] : null);
                    if (cveObj != null)
                    {
                        payload["nvdStatus"] = JsonHelper.GetStr(cveObj, "vulnStatus");
                        payload["nvdPublished"] = JsonHelper.GetStr(cveObj, "published");
                        payload["nvdLastModified"] = JsonHelper.GetStr(cveObj, "lastModified");

                        var refs = new List<string>();
                        var refList = JsonHelper.AsList(cveObj.ContainsKey("references") ? cveObj["references"] : null);
                        if (refList != null)
                        {
                            foreach (var r in refList)
                            {
                                var rd = JsonHelper.AsDict(r);
                                string u = JsonHelper.GetStr(rd, "url");
                                if (!string.IsNullOrEmpty(u) && !refs.Contains(u)) refs.Add(u);
                                if (refs.Count >= 10) break;
                            }
                        }
                        payload["references"] = refs;

                        var cwes = new List<string>();
                        var weakList = JsonHelper.AsList(cveObj.ContainsKey("weaknesses") ? cveObj["weaknesses"] : null);
                        if (weakList != null)
                        {
                            foreach (var w in weakList)
                            {
                                var wd = JsonHelper.AsDict(w);
                                var dList = JsonHelper.AsList(wd != null && wd.ContainsKey("description") ? wd["description"] : null);
                                if (dList != null)
                                {
                                    foreach (var d in dList)
                                    {
                                        var dd = JsonHelper.AsDict(d);
                                        string val = JsonHelper.GetStr(dd, "value");
                                        if (!string.IsNullOrEmpty(val) && !cwes.Contains(val)) cwes.Add(val);
                                    }
                                }
                            }
                        }
                        payload["cwes"] = cwes;
                    }
                }
            }
            catch (Exception ex)
            {
                payload["nvdError"] = ex.Message;
            }

            return payload;
        }

        private static string ParseRssDate(string pubDate)
        {
            DateTime dt;
            if (DateTime.TryParse(pubDate, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out dt))
                return dt.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            return DateTime.UtcNow.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        }

        private static string ToTitle(string s)
        {
            if (string.IsNullOrEmpty(s)) return "Unknown";
            return CultureInfo.InvariantCulture.TextInfo.ToTitleCase(s.Trim().ToLowerInvariant());
        }
    }
}
