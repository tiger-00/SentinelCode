import Foundation

/// Public model used by the UI to display analysis result.
struct FraudAnalysisResult {
    let score: Float          // 0.0 (high fraud risk) ... 1.0 (very safe)
    let riskText: String      // e.g. "احتمال الاحتيال: مرتفع"
    let detailText: String    // Extra explanation for the user
    let reasons: [String]     // Reasons why the message is suspicious
    let tips: [String]        // Tips to help user verify
    let linkStatusText: String // Summary of link status (safe / unsafe)
    
    // New fields for reporting
    let reportTargetName: String?      // e.g. "شركة موبايلي", "مصرف الراجحي", "هيئة الاتصالات والفضاء والتقنية"
    let reportMessage: String?         // Text used in UI alert to user
    let shouldShowReportNotice: Bool   // Whether UI should show “report sent” window
}


/// Internal helper describing one URL found in the message.
private struct URLInfo {
    let original: String
    let host: String?
    let scheme: String?
    let path: String?
    let query: String?
    
    /// Normalized host (lowercased, without www.)
    var normalizedHost: String? {
        guard let host = host?.lowercased() else { return nil }
        if host.hasPrefix("www.") {
            return String(host.dropFirst(4))
        }
        return host
    }
}

/// Internal model for known official brands / services.
private struct TrustedBrand {
    /// Human readable name (e.g. "أبشر")
    let displayName: String
    /// Keywords we search for inside the message text to detect this brand.
    let keywords: [String]
    /// Official domains that are considered safe for this brand.
    let officialDomains: [String]
}

/// Main entry point for analyzing messages and links.
struct FraudAnalyzer {
    
    /// Analyze full message text and return a structured result.
    /// - Parameter message: Raw message text (SMS, email preview, etc.)
    /// - Returns: FraudAnalysisResult used by the ViewController.
    static func analyze(message: String) -> FraudAnalysisResult {
        var score: Float = 1.0
        var reasons: [String] = []
        
        // Extract URLs from message using NSDataDetector (robust URL parsing).
        let urls = extractUrls(from: message)
        var linkReasons: [String] = []
        
        // --- Strategy 1: any URL at all ---
        if !urls.isEmpty {
            score -= 0.15
            linkReasons.append("الرسالة تحتوي على رابط واحد أو أكثر، وهذا يتطلب حذرًا إضافيًا قبل الضغط عليه.")
        }
        
        // --- Strategy 2: multiple different hosts ---
        let distinctHosts = Set(urls.compactMap { $0.host })
        if distinctHosts.count > 2 {
            score -= 0.10
            linkReasons.append("الرسالة تحتوي على روابط من أكثر من موقع مختلف، وهذا يزيد احتمال الاحتيال أو التشويش المتعمد.")
        }
        
        // Analyze each URL in detail (link-level strategies)
        for info in urls {
            analyze(urlInfo: info, score: &score, reasons: &linkReasons)
        }
        
        // --- Message-level strategies ---
        analyzeUrgency(in: message, score: &score, reasons: &reasons)
        analyzeSensitiveDataRequest(in: message, score: &score, reasons: &reasons)
        analyzeMoneyBait(in: message, score: &score, reasons: &reasons)
        analyzeStyleNoise(in: message, score: &score, reasons: &reasons)
        
        
        
        // New advanced checks
               analyzeChannelMismatch(in: message, score: &score, reasons: &reasons)
               analyzeTooGoodToBeTrueOffers(in: message, score: &score, reasons: &reasons)
               analyzeSuspiciousMixOfLanguages(in: message, score: &score, reasons: &reasons)
        // --- Brand vs official domain consistency (new advanced strategy) ---
        analyzeOfficialBrandConsistency(in: message, urls: urls, score: &score, reasons: &reasons)
        
        // Merge link-specific reasons into global reasons
        reasons.append(contentsOf: linkReasons)
        
        // --- Slight positive adjustment if message explicitly warns user not to share password ---
        let lower = message.lowercased()
        if lower.contains("لا تشارك كلمة المرور") || lower.contains("لا تشارك رمز التحقق") {
            score += 0.05
        }
        
        // Clamp score to [0,1]
        score = max(0, min(1, score))
        
        // Build top-level texts
        let riskText: String
        let detailText: String
        
        switch score {
        case 0.0..<0.25:
            riskText = "احتمال الاحتيال: مرتفع جدًا"
            detailText = "نوصيك بعدم التفاعل مع هذه الرسالة أو الضغط على أي رابط بداخلها، واحذفها فورًا."
        case 0.25..<0.5:
            riskText = "احتمال الاحتيال: مرتفع"
            detailText = "في إشارات كثيرة مريبة، تأكد من المصدر قبل أي خطوة، ويفضل تجاهل الرسالة."
        case 0.5..<0.75:
            riskText = "احتمال الاحتيال: متوسط"
            detailText = "بعض عناصر الرسالة مريبة، نوصيك بالتحقق يدويًا وعدم مشاركة أي بيانات حساسة."
        case 0.75..<0.95:
            riskText = "احتمال الاحتيال: منخفض"
            detailText = "ما فيه مؤشرات قوية على الاحتيال، لكن يظل من الأفضل تأكيد أن الموقع هو الجهة الصحيحة قبل أي إجراء."
        default:
            riskText = "احتمال الاحتيال: منخفض جدًا"
            detailText = "الرسالة تبدو قريبة من الرسائل الطبيعية، ومع ذلك يبقى القرار النهائي ومسؤولية التحقق عليك."
        }
        
        // Build link status summary based on what we saw
        let linkStatusText = buildLinkStatusText(urls: urls, linkReasons: linkReasons, score: score)
        
        // Fallback: if no reasons were found, add a generic explanation
        if reasons.isEmpty {
            reasons.append("ما وجدنا مؤشرات احتيالية واضحة في النص، لكن يفضل دائمًا التحقق من الجهة الرسمية قبل أي خطوة.")
        }
        
        // Generic tips that always make sense
        let tips: [String] = [
            "لا تضغط على الروابط مباشرة من الرسائل المجهولة، واكتب العنوان يدويًا في المتصفح.",
            "تأكد من اسم الموقع جيدًا وأنه يطابق الجهة الرسمية التي تتوقعها.",
            "تجنب إدخال كلمة المرور أو رمز التحقق أو البيانات البنكية في مواقع غير موثوقة.",
            "في حال الشك، تواصل مع الجهة الرسمية عبر قنواتها المعروفة وليس عبر رابط الرسالة.",
            "حتى لو كان الرابط يشبه الجهة الرسمية، تذكّر أن المحتالين يقلّدون الأسماء بشكل متقن."
        ]
        // --- Decide if we should suggest reporting and to whom ---
               let reportTarget = detectReportTarget(for: message, urls: urls, score: score)
               
               let shouldShowReportNotice: Bool
               if score < 0.5, !urls.isEmpty, reportTarget != nil {
                   // High or medium risk + message has URLs + we know a target
                   shouldShowReportNotice = true
               } else {
                   shouldShowReportNotice = false
               }
               
               let reportMessage: String?
               if let target = reportTarget, shouldShowReportNotice {
                   // This text will be used in the alert shown to the user
                   reportMessage = "قمنا بتحليل هذه الرسالة واكتشفنا وجود رابط عالي الخطورة. تم تجهيز معلومات البلاغ للجهة المختصة (\(target)). يُنصح باستكمال تقديم البلاغ عبر القنوات الرسمية الخاصة بهم."
               } else {
                   reportMessage = nil
               }
        
        return FraudAnalysisResult(
                    score: score,
                    riskText: riskText,
                    detailText: detailText,
                    reasons: reasons,
                    tips: tips,
                    linkStatusText: linkStatusText,
                    reportTargetName: reportTarget,
                    reportMessage: reportMessage,
                    shouldShowReportNotice: shouldShowReportNotice
                )
    }
}

// MARK: - URL extraction & analysis

extension FraudAnalyzer {
    
    /// Extract URLs using NSDataDetector instead of manual string splitting.
    /// - Parameter text: Raw message text.
    /// - Returns: Array of URLInfo models.
    private static func extractUrls(from text: String) -> [URLInfo] {
        guard let detector = try? NSDataDetector(types: NSTextCheckingResult.CheckingType.link.rawValue) else {
            return []
        }
        
        let range = NSRange(text.startIndex..., in: text)
        let matches = detector.matches(in: text, options: [], range: range)
        
        return matches.compactMap { result -> URLInfo? in
            guard let url = result.url else { return nil }
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
            return URLInfo(
                original: url.absoluteString,
                host: components?.host,
                scheme: components?.scheme,
                path: components?.percentEncodedPath,
                query: components?.percentEncodedQuery
            )
        }
    }
    
    /// Decide which authority should receive a report for this message.
    /// This only decides the "label" shown to the user, real reporting
    /// (API / email / form) is a separate step.
    private static func detectReportTarget(
        for text: String,
        urls: [URLInfo],
        score: Float
    ) -> String? {
        // If risk is low, no need to show reporting suggestion
        guard score < 0.5 else { return nil }
        guard !urls.isEmpty else { return nil }
        
        let lowerText = text.lowercased()
        let brands = knownTrustedBrands()
        
        // Detect brands mentioned in the message
        let mentionedBrands = brands.filter { brand in
            brand.keywords.contains(where: { keyword in
                lowerText.contains(keyword.lowercased())
            })
        }
        
        // If we have a clear telecom brand, report to that operator
        if let telecomBrand = mentionedBrands.first(where: { brand in
            brand.displayName.contains("Mobily")
            || brand.displayName.contains("STC")
            || brand.displayName.contains("Zain")
            || brand.displayName.contains("Virgin")
            || brand.displayName.contains("Lebara")
        }) {
            return "شركة \(telecomBrand.displayName)"
        }
        
        // If we have a bank, report to the bank + regulator conceptually
        if let bankBrand = mentionedBrands.first(where: { brand in
            brand.displayName.contains("بنك")
            || brand.displayName.contains("مصرف")
        }) {
            return "\(bankBrand.displayName) والبنك المركزي السعودي (ساما)"
        }
        
        // If we have a government e-service, report to its owner ministry
        if let govBrand = mentionedBrands.first(where: { brand in
            brand.displayName.contains("أبشر")
            || brand.displayName.contains("نفاذ")
            || brand.displayName.contains("وزارة")
            || brand.displayName.contains("منصة")
        }) {
            return "الجهة المالكة لخدمة \(govBrand.displayName) والجهات المختصة بمكافحة الاحتيال الرقمي"
        }
        
        // Fallback: general authority for digital fraud in KSA
        return "الجهات المختصة بمكافحة الاحتيال الرقمي"
    }

    
    /// Analyze a single URL and update the global score and reasons.
    /// - Parameters:
    ///   - urlInfo: Parsed URL information.
    ///   - score: Reference to global score.
    ///   - reasons: Reference to reasons specific to links.
    private static func analyze(urlInfo: URLInfo, score: inout Float, reasons: inout [String]) {
        let urlLower = urlInfo.original.lowercased()
        let hostLower = urlInfo.host?.lowercased() ?? ""
        
        // Strategy 1: plain HTTP (no HTTPS)
        if let scheme = urlInfo.scheme, scheme == "http" {
            score -= 0.15
            reasons.append("الرابط يستخدم بروتوكول http بدون تشفير، وهذا أضعف أمانًا من https.")
        }
        
        // Strategy 2: known short-link services
        if isShortener(url: urlLower) {
            score -= 0.25
            reasons.append("الرابط مختصر (short link) وقد يخفي العنوان الحقيقي للموقع.")
        }
        
        // Strategy 3: tracking parameters in query
        if hasTrackingParams(url: urlLower) {
            score -= 0.10
            reasons.append("الرابط يحتوي على معاملات تتبع للنقرات (tracking parameters)، مما يسمح بتتبع تحركاتك بدقة.")
        }
        
        // Strategy 4: suspicious TLDs
        if hasSuspiciousTld(url: urlLower) {
            score -= 0.15
            reasons.append("نطاق الموقع يستخدم امتدادًا غير شائع في الخدمات الرسمية، وقد يكون مؤشرًا على موقع احتيالي.")
        }
        
        // Strategy 5: host is an IP address
        if let host = urlInfo.host, hostIsIpAddress(host) {
            score -= 0.20
            reasons.append("الموقع يستخدم عنوان IP بدل اسم نطاق واضح، وهذا شائع في الروابط الاحتيالية.")
        }
        
        // Strategy 6: very long URL
        if urlInfo.original.count > 120 {
            score -= 0.10
            reasons.append("الرابط طويل بشكل غير معتاد، وهذا قد يستخدم لإخفاء مسار أو معلمات مشبوهة.")
        }
        
        // Strategy 7: suspicious keywords in host / path
        if containsSuspiciousKeyword(in: urlLower) {
            score -= 0.15
            reasons.append("نص الرابط يحتوي على كلمات مثل login/verify/free/bonus والتي تُستخدم أحيانًا في صفحات مزيفة.")
        }
        
        // Strategy 8: Punycode domains (homograph attacks)
        if hostLower.contains("xn--") {
            score -= 0.25
            reasons.append("اسم الموقع يستخدم صيغة Punycode، وهذا يُستغل أحيانًا في انتحال أسماء مواقع معروفة.")
        }
        
        // Strategy 9: many subdomains (deep host nesting)
        if !hostLower.isEmpty {
            let components = hostLower.split(separator: ".")
            if components.count >= 4 {
                score -= 0.10
                reasons.append("الموقع يحتوي على مستويات فرعية عديدة في النطاق، وهذا نمط شائع لبعض الروابط الاحتيالية.")
            }
        }
        
        // Strategy 10: random-looking path segments
        if let path = urlInfo.path, containsLongRandomToken(in: path) {
            score -= 0.10
            reasons.append("مسار الرابط يحتوي على جزء طويل وعشوائي، وهو نمط شائع في الروابط الاحتيالية.")
        }
        
        // Strategy 11: brand impersonation in host (generic check)
        if let host = urlInfo.host, looksLikeBrandImpersonation(host: hostLower) {
            score -= 0.15
            reasons.append("اسم الموقع يحتوي على كلمة تبدو كاسم جهة معروفة داخل نطاق غريب، وهذا قد يكون انتحالًا للعلامة.")
        }
        
        // Strategy 12: government-like domains (very small positive hint)
        if let normalizedHost = urlInfo.normalizedHost, isGovDomain(host: normalizedHost) {
            score += 0.05
            reasons.append("الموقع ينتهي بامتداد حكومي مثل .gov.sa، ومع ذلك يظل التحقق اليدوي من العنوان مهمًا.")
        }
    }
    
    /// Check if URL belongs to a known shortener service.
    /// Check whether the given URL belongs to a known URL-shortening service.
    /// The function performs:
    /// - URL normalization
    /// - Domain extraction
    /// - Match against a curated list (including subdomains)
    /// - Regex fallback for hidden or obfuscated shorteners
    ///
    /// This makes the detection more robust and suitable for fraud analysis engines.
    private static func isShortener(url: String) -> Bool {

        // MARK: - Normalize URL
        let cleanedURL = url
            .lowercased()
            .trimmingCharacters(in: .whitespacesAndNewlines)

        // MARK: - Extract host domain
        guard let host = URL(string: cleanedURL)?.host else {
            return false
        }

        // MARK: - Known shortener services (extended & scalable)
        let knownShorteners: Set<String> = [
            "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly",
            "rebrand.ly", "cutt.ly", "is.gd", "buff.ly", "s.id",
            "shorturl.at", "clck.ru", "shrtco.de", "t.ly", "rb.gy",
            "adf.ly", "linkvertise.com", "v.gd", "ulvis.net"
        ]

        // Exact or subdomain match
        if knownShorteners.contains(where: { host == $0 || host.hasSuffix("." + $0) }) {
            return true
        }

        // MARK: - Regex fallback for suspicious patterns
        let suspiciousPatterns = [
            #"^[a-z0-9]{1,6}\.[a-z]{2,3}$"#,           // Very short domain: ex (x.co, yz.cc)
            #"^[a-z0-9]{1,10}\.(link|ly|gd|co)$"#      // suspicious shorteners
        ]

        for pattern in suspiciousPatterns {
            if let regex = try? NSRegularExpression(pattern: pattern),
               regex.firstMatch(in: host, range: NSRange(location: 0, length: host.count)) != nil {
                return true
            }
        }

        return false
    }

    
    /// Check if URL contains marketing / click tracking parameters.
    /// Detect whether the URL contains tracking / marketing parameters.
    /// This function is more robust than a simple `contains` string check:
    /// - Uses URLComponents for proper query parsing
    /// - Checks exact known tracking keys (utm_source, gclid, fbclid, etc.)
    /// - Detects generic tracking prefixes (utm_, pk_, mc_, etc.)
    /// - Detects suspicious fragments like "click", "track", "ref", "aff", "campaign"
    /// - Also inspects the URL fragment as a fallback
    private static func hasTrackingParams(url: String) -> Bool {
        
        // MARK: - Normalize URL string
        let cleaned = url
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        
        // Try to build URLComponents safely (handle missing scheme)
        func makeComponents(from raw: String) -> URLComponents? {
            if let comps = URLComponents(string: raw) {
                return comps
            }
            // If no scheme, try adding https://
            if !raw.contains("://"),
               let comps = URLComponents(string: "https://" + raw) {
                return comps
            }
            return nil
        }
        
        guard let components = makeComponents(from: cleaned) else {
            return false
        }
        
        // MARK: - Exact known tracking keys
        let exactTrackingKeys: Set<String> = [
            "utm_source",
            "utm_medium",
            "utm_campaign",
            "utm_term",
            "utm_content",
            "gclid",
            "fbclid",
            "dclid",
            "msclkid",
            "yclid",
            "clickid",
            "mc_eid",
            "icid",
            "scid",
            "tracking",
            "ref",
            "refid",
            "affiliate",
            "affid",
            "aff_id"
        ]
        
        // MARK: - Prefix-based tracking keys (utm_*, pk_*, mc_*, etc.)
        let trackingKeyPrefixes: [String] = [
            "utm_",
            "pk_",       // Piwik / Matomo analytics
            "mc_",       // Mailchimp
            "ic_",       // Internal campaign
            "aff_",      // Affiliate
            "trk_",      // Generic tracking
            "cid_",      // Campaign id
        ]
        
        // MARK: - Suspicious fragments inside keys
        let suspiciousKeyFragments: [String] = [
            "track",
            "click",
            "campaign",
            "cid",
            "clid",
            "ref",
            "aff",
            "promo",
            "adgroup",
            "keyword"
        ]
        
        // Helper: check if a single query item looks like tracking
        func isTrackingItem(name: String, value: String?) -> Bool {
            let lowerName = name.lowercased()
            let lowerValue = (value ?? "").lowercased()
            
            // 1) Exact key match
            if exactTrackingKeys.contains(lowerName) {
                return true
            }
            
            // 2) Prefix patterns, e.g. utm_source, utm_custom, mc_cid, etc.
            if trackingKeyPrefixes.contains(where: { lowerName.hasPrefix($0) }) {
                return true
            }
            
            // 3) Suspicious fragments inside key name
            if suspiciousKeyFragments.contains(where: { lowerName.contains($0) }) {
                return true
            }
            
            // 4) As a fallback, some values can also indicate tracking
            if suspiciousKeyFragments.contains(where: { lowerValue.contains($0) }) {
                return true
            }
            
            return false
        }
        
        // MARK: - Check query items (main source of tracking params)
        if let items = components.queryItems, !items.isEmpty {
            for item in items {
                if isTrackingItem(name: item.name, value: item.value) {
                    return true
                }
            }
        }
        
        // MARK: - Also check fragment (#) for tracking-style parameters
        if let fragment = components.fragment?.lowercased(), !fragment.isEmpty {
            // Quick checks for utm_ and known tracking keys inside fragment
            if fragment.contains("utm_") ||
               fragment.contains("gclid") ||
               fragment.contains("fbclid") {
                return true
            }
            
            if suspiciousKeyFragments.contains(where: { fragment.contains($0) }) {
                return true
            }
        }
        
        return false
    }

    // MARK: - URL Intelligence Helpers

    /// Shared helper to build URLComponents from raw strings (with or without scheme).
    private static func components(for rawURL: String) -> URLComponents? {
        let cleaned = rawURL
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        
        if let comps = URLComponents(string: cleaned) {
            return comps
        }
        
        // Try auto-adding https:// when scheme is missing
        if !cleaned.contains("://"),
           let comps = URLComponents(string: "https://" + cleaned) {
            return comps
        }
        
        return nil
    }

    // MARK: - 1) Suspicious TLD Detection

    /// Check if URL uses a suspicious / high-risk top-level domain (TLD).
    /// This is more robust than a simple `contains` check:
    /// - Extracts host via URLComponents
    /// - Resolves the effective TLD
    /// - Flags cheap / abuse-prone / punycode domains
    private static func hasSuspiciousTld(url: String) -> Bool {
        guard let components = components(for: url),
              let host = components.host?.lowercased(),
              !host.isEmpty else {
            return false
        }
        
        // Known risky / often abused TLDs
        let riskyTLDs: Set<String> = [
            ".top", ".xyz", ".click", ".link", ".info", ".club", ".win",
            ".loan", ".work", ".country", ".support", ".download", ".monster",
            ".shopping", ".trade", ".gq", ".ml", ".cf", ".tk",
            ".ru", ".cn"  // can be tuned based on local threat intel
        ]
        
        // Extract effective TLD: last ".segment"
        let parts = host.split(separator: ".")
        guard parts.count >= 2 else {
            return false
        }
        
        let tld = "." + parts.last!
        
        // 1) Direct match against known risky TLDs
        if riskyTLDs.contains(tld) {
            return true
        }
        
        // 2) Punycode TLDs are often used in homograph / phishing attacks
        if tld.hasPrefix(".xn--") {
            return true
        }
        
        // 3) Very long or weird TLDs can also be suspicious in fraud context
        if tld.count > 6 {
            return true
        }
        
        return false
    }

    // MARK: - 2) IP Address Host Detection

    /// Check if host looks like a numeric IP address (IPv4 or IPv6-like).
    /// This is stricter than a simple regex:
    /// - Validates that each IPv4 octet is between 0 and 255
    /// - Optionally flags IPv6-style hosts as suspicious too
    private static func hostIsIpAddress(_ host: String) -> Bool {
        let trimmed = host
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        
        guard !trimmed.isEmpty else {
            return false
        }
        
        // MARK: - IPv4 detection (e.g. 192.168.1.10)
        let v4Parts = trimmed.split(separator: ".")
        if v4Parts.count == 4 {
            var allValid = true
            
            for part in v4Parts {
                // Each part must be digits only
                guard !part.isEmpty,
                      part.allSatisfy({ $0.isNumber }),
                      let value = Int(part), (0...255).contains(value) else {
                    allValid = false
                    break
                }
                
                // Optional: disallow leading zeros like "001"
                if part.count > 1, part.first == "0" {
                    allValid = false
                    break
                }
            }
            
            if allValid {
                return true
            }
        }
        
        // MARK: - Simple IPv6-style detection (e.g. 2a03:2880:f12f:83:face:b00c:0:25de)
        if trimmed.contains(":") {
            // Rough check: allow only hex digits and colons
            let allowed = CharacterSet(charactersIn: "0123456789abcdef:")
            if trimmed.unicodeScalars.allSatisfy({ allowed.contains($0) }) {
                return true
            }
        }
        
        return false
    }

    // MARK: - 3) Suspicious Keyword Detection

    /// Normalize text to catch basic "leet" obfuscation in phishing URLs.
    /// Example: "log1n", "1ogin", "securr3", etc.
    private static func normalizeLeet(_ text: String) -> String {
        var normalized = text.lowercased()
        let replacements: [String: String] = [
            "0": "o",
            "1": "i",
            "3": "e",
            "4": "a",
            "5": "s",
            "7": "t",
            "$": "s",
            "@": "a"
        ]
        
        for (from, to) in replacements {
            normalized = normalized.replacingOccurrences(of: from, with: to)
        }
        return normalized
    }

    /// Check if URL text contains high-risk phishing keywords in host / path / query.
    /// Much stronger than naive `contains`:
    /// - Extracts host, path, query, fragment
    /// - Normalizes leet-speak (e.g. "1ogin" → "login")
    /// - Searches for financial / security / urgency terms
    /// Detect whether the URL text contains high-risk phishing / financial / bait keywords.
    /// This version is much stronger than a flat substring check:
    /// - Separates host vs. path/query/fragment
    /// - Normalizes leet-speak (e.g. "1ogin" → "login")
    /// - Weights matches differently (host hits are more suspicious)
    /// - Adds Arabic & local-market keywords
    /// - Detects brand + action combinations (e.g. "bank" + "verify")
    private static func containsSuspiciousKeyword(in url: String) -> Bool {
        guard let components = components(for: url) else {
            return false
        }
        
        let rawHost = (components.host ?? "").lowercased()
        let rawBody = [
            components.path,
            components.query ?? "",
            components.fragment ?? ""
        ]
        .joined(separator: " ")
        .lowercased()
        
        // Normalize leet / obfuscation
        let host = normalizeLeet(rawHost)
        let body = normalizeLeet(rawBody)
        let combined = host + " " + body
        
        // MARK: - Keyword groups
        
        // Core security / phishing related keywords
        let coreSecurityKeywords: Set<String> = [
            "login", "logon", "signin", "sign-in", "sign_in",
            "account", "myaccount", "secure", "security", "safe",
            "verify", "verification", "verified",
            "update", "confirm", "confirmation", "unlock", "reset",
            "password", "passcode", "otp", "token", "code",
            "suspended", "limited", "locked"
        ]
        
        // Financial / payment / wallet keywords
        let financialKeywords: Set<String> = [
            "bank", "wallet", "card", "credit", "debit",
            "visa", "mastercard", "mada",
            "paypal", "appleid", "apple-id", "apple-pay", "applepay",
            "invoice", "refund", "billing", "payment", "payout",
            "iban", "swift", "transfer"
        ]
        
        // Social engineering & bait
        let baitKeywords: Set<String> = [
            "bonus", "gift", "free", "prize", "reward",
            "jackpot", "winner", "winning", "cashback",
            "offer", "promo", "promotion", "discount",
            "limited-time", "urgent", "now", "only-today"
        ]
        
        // Arabic / local-language suspicious words (for KSA / GCC context)
        let arabicKeywords: Set<String> = [
            "تسجيل الدخول", "تسجيل-الدخول", "دخول",
            "تحديث", "توثيق", "التحقق", "تحقق", "تأكيد",
            "ايقاف", "إيقاف", "تم ايقاف", "تجميد",
            "حسابك", "بياناتك", "محفظة", "بطاقتك", "البطاقة",
            "جائزة", "ربحت", "فزت", "هدية", "عرض خاص",
            "رابح", "مكافأة", "استرداد", "مبلغ مالي", "تحويل"
        ]
        
        // Known brands / financial entities (can be extended)
        let brandKeywords: Set<String> = [
            "stcpay", "mada", "apple", "appleid", "applepay",
            "paypal", "visa", "mastercard", "master",
            "bank", "riyadbank", "alahli", "alrajhi", "samba", "snb"
        ]
        
        // Action / urgency terms for combinations with brands
        let actionKeywords: Set<String> = [
            "login", "verify", "verification", "update",
            "confirm", "reset", "unlock", "secure",
            "ايقاف", "تحديث", "توثيق", "تحقق", "تأكيد"
        ]
        
        // MARK: - Scoring engine
        
        var score = 0
        
        /// Adds score if any of the given keywords appears in the text.
        /// This allows different weights for host vs body.
        func addScore(in text: String,
                      keywords: Set<String>,
                      weight: Int) {
            guard weight > 0, !text.isEmpty else { return }
            for keyword in keywords {
                if text.contains(keyword) {
                    score += weight
                }
            }
        }
        
        // Host hits are more suspicious than path/query hits
        addScore(in: host, keywords: coreSecurityKeywords, weight: 4)
        addScore(in: host, keywords: financialKeywords,  weight: 4)
        addScore(in: host, keywords: baitKeywords,       weight: 2)
        
        // Body (path + query + fragment) still matters but slightly less
        addScore(in: body, keywords: coreSecurityKeywords, weight: 3)
        addScore(in: body, keywords: financialKeywords,    weight: 3)
        addScore(in: body, keywords: baitKeywords,         weight: 2)
        
        // Arabic / local phishing language anywhere in URL text
        addScore(in: combined, keywords: arabicKeywords, weight: 3)
        
        // Brand + action combo = highly suspicious (e.g. "bank" + "verify")
        let hasBrand = brandKeywords.contains(where: { combined.contains($0) })
        let hasAction = actionKeywords.contains(where: { combined.contains($0) })
        if hasBrand && hasAction {
            score += 5
        }
        
        // Multiple different keyword families = more suspicious
        var familiesHit = 0
        if coreSecurityKeywords.contains(where: { combined.contains($0) }) { familiesHit += 1 }
        if financialKeywords.contains(where:    { combined.contains($0) }) { familiesHit += 1 }
        if baitKeywords.contains(where:         { combined.contains($0) }) { familiesHit += 1 }
        if arabicKeywords.contains(where:       { combined.contains($0) }) { familiesHit += 1 }
        
        if familiesHit >= 2 {
            score += 3
        }
        
        // MARK: - Threshold decision
        // Threshold can be tuned based on real-world testing.
        // Higher threshold = fewer false positives, lower = more aggressive.
        let threshold = 4
        
        return score >= threshold
    }


    
    /// Detect long random-like tokens in path (mixed letters/digits).
    ///
    private static func containsLongRandomToken(in path: String) -> Bool {
        // Split by typical delimiters
        
        let separators = CharacterSet(charactersIn: "/?&=_-")
        let parts = path.components(separatedBy: separators)
        
        for part in parts {
            let trimmed = part.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.count < 12 { continue }
            
            let digitsCount = trimmed.filter { $0.isNumber }.count
            let lettersCount = trimmed.filter { $0.isLetter }.count
            
            // Heuristic: long token with mixed digits and letters
            if digitsCount >= 4 && lettersCount >= 4 {
                return true
            }
        }
        return false
    }
    
    /// Detect brand impersonation patterns in a hostname.
    /// This is much stronger than a naive `contains` check:
    /// - Uses per-brand profiles (aliases, official hosts, safe suffixes)
    /// - Supports Arabic / local brands (Absher, STC Pay, KSA banks, etc.)
    /// - Normalizes basic "leet" obfuscation (e.g. stc-pay → 5tcpay, app1e → apple)
    /// - Flags brand usage on non-official domains or strange TLDs as impersonation
    private static func looksLikeBrandImpersonation(host: String) -> Bool {
        let rawHost = host
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: ".")) // remove trailing dot if any
        
        guard !rawHost.isEmpty else { return false }
        
        // Normalize leet / simple obfuscation (you already have this helper)
        let normalizedHost = normalizeLeet(rawHost)
        
        // Strip common benign prefixes to get a "core host" for some checks
        let coreHost: String = {
            var h = normalizedHost
            let prefixes = ["www.", "m.", "login.", "secure.", "app.", "api."]
            for p in prefixes where h.hasPrefix(p) {
                h.removeFirst(p.count)
                break
            }
            return h
        }()
        
        // MARK: - Small helper types
        
        struct BrandProfile {
            let name: String                 // For reference / logging
            let keywords: [String]           // Variants to search for in host
            let safeHosts: Set<String>       // Exact official hosts
            let safeSuffixes: Set<String>    // Allowed suffixes (.absher.sa, .apple.com, ...)
        }
        
        // MARK: - Known brands (local + global)
        // You can extend this table anytime without touching the logic.
        let brands: [BrandProfile] = [
            BrandProfile(
                name: "Absher",
                keywords: ["absher", "ابشر"],
                safeHosts: [
                    "absher.sa",
                    "www.absher.sa",
                    "login.absher.sa",
                    "new.absher.sa"
                ],
                safeSuffixes: [
                    ".absher.sa",
                    ".moi.gov.sa"
                ]
            ),
            BrandProfile(
                name: "Nafath",
                keywords: ["nafath", "nafaz", "نفاذ"],
                safeHosts: [
                    "nafath.sa",
                    "login.nafath.sa"
                ],
                safeSuffixes: [
                    ".nafath.sa"
                ]
            ),
            BrandProfile(
                name: "STC / STC Pay",
                keywords: ["stc", "stcpay", "stc-pay", "s pay", "اس تي سي"],
                safeHosts: [
                    "stc.com.sa",
                    "www.stc.com.sa",
                    "stcpay.com.sa",
                    "www.stcpay.com.sa"
                ],
                safeSuffixes: [
                    ".stc.com.sa",
                    ".stcpay.com.sa"
                ]
            ),
            BrandProfile(
                name: "Saudi Banks",
                keywords: [
                    "alrajhi", "rajhi",
                    "snb", "alahli", "ahli",
                    "riyadbank", "riyad",
                    "anb", "albilad", "bilad",
                    "alinma", "inma",
                    "aljazira", "jazira",
                    "bank", "mada"
                ],
                safeHosts: [],
                safeSuffixes: [
                    ".com.sa",    // most banks use *.com.sa official domains
                    ".com"        // for some international brands
                ]
            ),
            BrandProfile(
                name: "Apple",
                keywords: ["apple", "appleid", "icloud", "appstore"],
                safeHosts: [
                    "apple.com",
                    "www.apple.com",
                    "appleid.apple.com",
                    "icloud.com",
                    "www.icloud.com",
                    "idmsa.apple.com"
                ],
                safeSuffixes: [
                    ".apple.com",
                    ".icloud.com"
                ]
            ),
            BrandProfile(
                name: "Google",
                keywords: ["google", "gmail", "gpay", "googlepay", "android"],
                safeHosts: [
                    "google.com",
                    "accounts.google.com",
                    "gmail.com"
                ],
                safeSuffixes: [
                    ".google.com",
                    ".gmail.com"
                ]
            ),
            BrandProfile(
                name: "PayPal",
                keywords: ["paypal"],
                safeHosts: [
                    "paypal.com",
                    "www.paypal.com"
                ],
                safeSuffixes: [
                    ".paypal.com"
                ]
            ),
            BrandProfile(
                name: "Visa / Mastercard",
                keywords: ["visa", "mastercard", "master-card", "master"],
                safeHosts: [
                    "visa.com",
                    "www.visa.com",
                    "mastercard.com",
                    "www.mastercard.com"
                ],
                safeSuffixes: [
                    ".visa.com",
                    ".mastercard.com"
                ]
            )
        ]
        
        // TLDs that are often abused in phishing (you can tune this)
        let riskyTLDs: Set<String> = [
            ".top", ".xyz", ".click", ".link", ".info", ".club", ".win",
            ".loan", ".work", ".country", ".support", ".download", ".monster",
            ".gq", ".ml", ".cf", ".tk"
        ]
        
        // Extract simple TLD from host for extra suspicion
        func extractTLD(from host: String) -> String? {
            let parts = host.split(separator: ".")
            guard parts.count >= 2 else { return nil }
            
            // handle .com.sa / .gov.sa style
            if parts.last == "sa", parts.count >= 3 {
                return "." + parts[parts.count - 2] + ".sa"
            }
            return "." + parts.last!
        }
        
        let tld = extractTLD(from: coreHost)
        
        // MARK: - Scoring engine
        
        var score = 0
        
        for brand in brands {
            // Does this host look like it's referencing this brand?
            let matchesBrand = brand.keywords.contains(where: { keyword in
                normalizedHost.contains(keyword)
            })
            
            guard matchesBrand else { continue }
            
            // If host is exactly known safe host → do not flag
            if brand.safeHosts.contains(rawHost) || brand.safeHosts.contains(coreHost) {
                // legitimate brand domain, no impersonation
                continue
            }
            
            // Check if host ends with any official safe suffixes for this brand
            let isSafeSuffix = brand.safeSuffixes.contains(where: { suffix in
                coreHost.hasSuffix(suffix) || rawHost.hasSuffix(suffix)
            })
            
            if isSafeSuffix {
                // Example: login.absher.sa → acceptable
                // We do not treat this as impersonation
                continue
            }
            
            // From here: host references brand BUT is not in official list/suffixes
            // → this is already suspicious.
            score += 5
            
            // Brand appearing in subdomain with unrelated parent domain
            // Example: absher.secure-update-login.com
            if coreHost.contains(".") {
                let parts = coreHost.split(separator: ".")
                if parts.count >= 3 {
                    let sldAndTld = parts.suffix(2).joined(separator: ".")
                    // if second-level domain does not contain the brand keyword at all
                    let lowerSLD = sldAndTld.lowercased()
                    if !brand.keywords.contains(where: { lowerSLD.contains($0) }) {
                        score += 3
                    }
                }
            }
            
            // Risky / weird TLD used with brand name
            if let tld = tld, riskyTLDs.contains(tld) {
                score += 3
            }
            
            // Brand + extra buzzwords in host (classic phishing pattern)
            let highRiskSuffixFragments = [
                "secure", "security", "update", "login", "signin",
                "verify", "verification", "confirm", "reset", "support"
            ]
            if highRiskSuffixFragments.contains(where: { normalizedHost.contains($0) }) {
                score += 2
            }
            
            // Very long host with brand in the middle often indicates impersonation:
            // e.g. "secure-absher-login-update-confirm-account.com"
            if coreHost.count > 25 {
                score += 1
            }
        }
        
        // Threshold: you can tune this based on real data.
        // 0–3  → likely benign or ambiguous
        // 4+   → suspicious brand impersonation
        return score >= 4
    }

    
    /// Check if host is government-like (e.g. .gov.sa).
    private static func isGovDomain(host: String) -> Bool {
        return host.hasSuffix(".gov.sa")
    }
}

// MARK: - Message-level strategies

extension FraudAnalyzer {
    
    /// Detect urgency / fear language used to push the user to act quickly.
    /// Analyze the presence of urgency / fear-trigger words in Arabic phishing messages.
    /// This detects psychological manipulation patterns:
    /// - Urgency (24 hours, immediately, فورًا…)
    /// - Fear (إيقاف، تعليق، حظر…)
    /// - Threatening tone
    /// - Pressure to act quickly
    /// The function decreases score and logs reasons.
    private static func analyzeUrgency(in text: String, score: inout Float, reasons: inout [String]) {
        
        let t = text.replacingOccurrences(of: "أ", with: "ا") // normalize hamza
        
        // Extremely common urgency & fear keywords in Arabic phishing
        let urgentKeywords: [String] = [
            // Time pressure
            "خلال 24 ساعه", "خلال 24 ساعة", "خلال 48 ساعة", "خلال 48 ساعه",
            "خلال 12 ساعة", "خلال 12 ساعه", "خلال ساعة", "خلال ساعه",
            "اليوم فقط", "الان فقط", "قبل انتهاء المهلة",
            "انتهت المهلة", "تنتهي المهلة", "مدة محدودة",
            "بقي وقت قليل", "متبقي وقت قليل",

            // Direct urgency
            "فورا", "فوراً", "فوري", "بشكل عاجل", "بشكل فوري",
            "بأسرع وقت", "بسرعة", "باسرع وقت", "على الفور", "يجب عليك الان",
            
            // Delegitimization / account threat
            "تم تعليق", "تم ايقاف", "ايقاف الحساب", "ايقاف حسابك", "إيقاف حسابك",
            "تعليق حسابك", "تم ايقاف بطاقتك", "تم حظر بطاقتك", "تم حظر حسابك",
            "سيتم تعليق الحساب", "سيتم ايقاف الحساب", "سيتم تجميد الحساب",
            "سيتم ايقاف خدماتك", "ايقاف خدمتك", "سيتم تعطيل حسابك",
            
            // Threats
            "آخر فرصة", "اخر فرصة", "نهائيا", "نهائيًا", "سيتم الحذف نهائيا",
            "تحذير هام", "تنبيه هام", "انذار", "انذار نهائي",
            
            // Pressure phrases
            "مطلوب بشكل عاجل", "ضروري جدا", "مهم جدا", "يجب عليك التحديث",
            "يرجى التحديث فورا", "عليك التحديث الآن", "عليك تحديث بياناتك الآن",
            "يرجى تأكيد الحساب الان", "يرجى التحقق فورا",

            // Fake “official” tone
            "سيتم اتخاذ اجراء", "إجراء فوري مطلوب", "مطلوب اجراء عاجل",
            "يرجى مراجعة الحساب فوراً", "يرجى الاستجابة فورًا",
            
            // Financial pressure
            "تم خصم", "سيتم خصم", "غرامه", "غرامة", "رسوم تأخير",
            "سوف يتم سحب رصيدك", "سيتم اغلاق محفظتك",
            "تم تعطيل محفظتك", "تعليق محفظتك", "تعليق البطاقة",
            
            // Scam-style rewards (urgent)
            "ربحت", "فزت", "تهانينا", "جائزة", "عرض خاص لفترة محدودة"
        ]
        
        // Count how many urgency triggers are in the message
        var hits = 0
        for keyword in urgentKeywords {
            if t.contains(keyword) {
                hits += 1
            }
        }
        
        // No urgency → return
        if hits == 0 { return }
        
        // Reduce score based on number of signals
        // 1 keyword  → -0.20
        // 2–3       → -0.35
        // 4+        → -0.50
        if hits == 1 {
            score -= 0.20
        } else if hits <= 3 {
            score -= 0.35
        } else {
            score -= 0.50
        }
        
        reasons.append("الرسالة تحتوي على عبارات استعجال أو تهديد أو ضغط نفسي، وهي أسلوب شائع في الاحتيال لإجبارك على التصرّف بدون تفكير.")
    }

    
    /// Detects whether the message is attempting to collect sensitive personal
    /// or financial information. This includes:
    /// - Banking data
    /// - Card numbers / CVV
    /// - Passwords / OTP / login credentials
    /// - National ID / Iqama info
    /// - Fake verification or identity confirmation requests
    ///
    /// Stronger than simple substring search:
    /// - Looks for many Arabic variants & spellings
    /// - Detects disguised keywords
    /// - Uses hit-count scoring
    private static func analyzeSensitiveDataRequest(in text: String, score: inout Float, reasons: inout [String]) {
        
        let t = text
            .lowercased()
            .replacingOccurrences(of: "أ", with: "ا") // normalize hamza
        
        // MARK: - Core sensitive data indicators
        let sensitiveKeywords: [String] = [
            // Passwords & login
            "كلمة المرور", "كلمة السر", "الرقم السري", "الرقم السرى",
            "بيانات الدخول", "بيانات حسابك", "passcode",
            "password", "login info",
            
            // OTP / verification codes
            "otp", "o.t.p", "او تي بي", "كود التحقق", "رمز التحقق",
            "رمز الدخول", "رمز التاكيد", "رمز التأكيد", "كود التاكيد",
            "كود التفعيل", "رمز التفعيل", "verification code",
            
            // National ID / Iqama
            "رقم الهوية", "رقم الهويه", "الهوية الوطنية", "الهوية",
            "الاقامة", "رقم الاقامة", "تحديث هويتك", "حدث هويتك",
            "تاكيد الهوية", "verifying your identity",
            
            // Full names & identity
            "اسمك الكامل", "الاسم الرباعي", "بياناتك الشخصية",
            
            // Banking details
            "بياناتك البنكية", "بيانات بنكيه", "الحساب البنكي",
            "تأكيد حسابك البنكي", "رقم الحساب", "iban", "آيبان", "ايبان",
            "swift code",
            
            // Cards
            "رقم البطاقة", "رقم البطاقه", "cvv", "c.v.v", "بيانات البطاقة",
            "الرقم الموجود خلف البطاقة", "رقم خلف البطاقة",
            "expiry date", "تواريخ الانتهاء",
            
            // Asking for photos
            "صورة بطاقتك", "صورة الهوية", "صورة الاقامة", "ارسل صورة",
            "صورة الفيزا", "صورة الماستر", "صورة البنك",
            
            // Fake verification / confirmation
            "تاكيد البيانات", "تحديث البيانات", "مراجعة البيانات",
            "تحديث معلوماتك", "اكمال التسجيل", "اكمال عملية التحقق",
            "verify your account", "update your information",
            
            // Access credentials
            "اسم المستخدم", "user name", "username",
            "security code",
            
            // Misc scam-like data requests
            "رقم المحفظة", "رقم المحفظه", "بيانات محفظتك",
            "الرقم المرجعي", "reference number", "customer id"
        ]
        
        var hits = 0
        for keyword in sensitiveKeywords {
            if t.contains(keyword) {
                hits += 1
            }
        }
        
        if hits == 0 { return }
        
        // MARK: - Scoring logic
        // 1 keyword → suspicious
        // multiple → highly suspicious
        switch hits {
        case 1:
            score -= 0.25
        case 2...3:
            score -= 0.40
        default:
            score -= 0.55
        }
        
        reasons.append("الرسالة تطلب معلومات حساسة (مثل كلمات مرور، رموز تحقق أو بيانات مالية)، وهذا مؤشر احتيال قوي.")
    }

    
    /// Detect cases where a message claims to be from an official / institutional entity
    /// (bank, government, Absher, Nafath, etc.) but pushes the user to contact
    /// via WhatsApp, random mobile number, or social messaging channels.
    /// This is a classic fraud pattern: "official tone" + "unofficial channel".
    private static func analyzeChannelMismatch(
        in text: String,
        score: inout Float,
        reasons: inout [String]
    ) {
        // Basic normalization for Arabic forms
        let lower = text
            .lowercased()
            .replacingOccurrences(of: "أ", with: "ا")
            .replacingOccurrences(of: "إ", with: "ا")
            .replacingOccurrences(of: "آ", with: "ا")
        
        // Helper to count how many patterns appear in the text
        func countMatches(in haystack: String, patterns: [String]) -> Int {
            var count = 0
            for p in patterns where haystack.contains(p) {
                count += 1
            }
            return count
        }
        
        // MARK: - Official / institutional claim indicators
        let officialClaimKeywords: [String] = [
            // Generic official terms
            "الجهات الرسمية", "جهة رسمية", "الجهة الرسمية",
            "الوزارة", "وزارة", "وزارة الداخلية", "وزارة المالية",
            "البنك", "البنوك", "بنك", "مصرف",
            "مؤسسة النقد", "البنك المركزي السعودي",
            "منصة حكومية", "منصتكم", "حسابك لدينا",
            "عميلنا الكريم", "عميلنا", "حسابكم", "عزيزي العميل",
            
            // Specific Saudi systems / platforms
            "ابشر", "absher",
            "نفاذ", "nafath", "nafaz",
            "سداد", "sadad",
            "حساب المواطن",
            "تطبيق البنك", "تطبيق الراجحي", "تطبيق الاهلي", "تطبيق الانماء",
            
            // Semi-official tone
            "خدمة العملاء", "خدمة عملاء", "قسم المتابعة", "ادارة الحسابات",
            "الدعم الفني", "ادارة البنك",
            
            // English official-ish words
            "ministry", "government", "gov.sa", "official", "support team", "customer care"
        ]
        
        // MARK: - Informal / personal channel indicators
        let personalChannelKeywords: [String] = [
            // WhatsApp
            "whatsapp", "واتساب", "واتس اب", "واتس", "رابط واتساب",
            "ارسل لنا على الواتس", "تواصل عبر الواتساب",
            
            // Generic "contact us on number"
            "تواصل على رقم", "تواصل على", "تواصل معنا على",
            "راسلنا على", "اتصل على", "تواصل جوال", "على الجوال",
            "على هذا الرقم", "عبر هذا الرقم",
            
            // Other social / messaging channels
            "تيليجرام", "تلغرام", "telegram",
            "سناب", "snapchat", "snap",
            "انستقرام", "instagram",
            "فيسبوك", "facebook",
            "رسالة واتس", "رسالة واتساب",
            
            // Very informal closings with a number
            "للاستفسار الرجاء التواصل على", "للاستفسار تواصل على"
        ]
        
        // MARK: - Phone number pattern (Saudi-style, common scam pattern)
        let hasSaudiMobileNumber: Bool = {
            // Patterns:
            // 05XXXXXXXX
            // +9665XXXXXXXX
            // 009665XXXXXXXX
            let patterns = [
                #"05\d{8}"#,          // e.g. 0551234567
                #"\+9665\d{8}"#,      // e.g. +966501234567
                #"009665\d{8}"#       // e.g. 00966501234567
            ]
            for pat in patterns {
                if let regex = try? NSRegularExpression(pattern: pat) {
                    let range = NSRange(location: 0, length: lower.utf16.count)
                    if regex.firstMatch(in: lower, range: range) != nil {
                        return true
                    }
                }
            }
            return false
        }()
        
        // Count matches instead of simple Bool
        let officialHits = countMatches(in: lower, patterns: officialClaimKeywords)
        let personalHits = countMatches(in: lower, patterns: personalChannelKeywords)
        
        // If there is no official claim at all → no channel mismatch risk
        if officialHits == 0 { return }
        
        // Check if the message pushes to personal / informal channels
        let hasInformalChannel = (personalHits > 0) || hasSaudiMobileNumber
        
        guard hasInformalChannel else { return }
        
        // MARK: - Scoring logic
        // Base penalty for mismatch: official tone + WhatsApp / mobile
        var penalty: Float = 0.20
        
        // If many official phrases + clear WhatsApp + explicit number → increase penalty
        if officialHits >= 2 && personalHits >= 1 && hasSaudiMobileNumber {
            penalty = 0.40
        } else if (officialHits >= 2 && personalHits >= 1) || hasSaudiMobileNumber {
            penalty = 0.30
        }
        
        score -= penalty
        
        reasons.append(
            "الرسالة تستخدم أسلوب جهة رسمية (مثل بنك أو منصة حكومية) لكنها تطلب التواصل عبر جوال أو واتساب، وهذا سلوك شائع في محاولات الاحتيال وليس من طريقة عمل الجهات الرسمية."
        )
    }

    
    /// Detect unrealistic / too-good-to-be-true offers combined with links.
    /// Examples:
    /// - Free money, doubled balance, huge gifts
    /// - No conditions / no fees
    /// - Time-limited aggressive marketing with a link
    /// The more marketing-bait patterns + links, the higher the penalty.
    private static func analyzeTooGoodToBeTrueOffers(
        in text: String,
        score: inout Float,
        reasons: inout [String]
    ) {
        let normalized = text
            .lowercased()
            .replacingOccurrences(of: "أ", with: "ا")
            .replacingOccurrences(of: "إ", with: "ا")
            .replacingOccurrences(of: "آ", with: "ا")
        
        // MARK: - Link indicators
        let linkIndicators = [
            "http://", "https://", "www.",
            "bit.ly", "tinyurl.com", "t.co", "s.id"
        ]
        let hasLink = linkIndicators.contains(where: { normalized.contains($0) })
        
        // If no link at all → usually less interesting for this rule
        if !hasLink { return }
        
        // Helper
        func countMatches(_ patterns: [String]) -> Int {
            var hits = 0
            for p in patterns where normalized.contains(p) {
                hits += 1
            }
            return hits
        }
        
        // MARK: - Offer / reward phrases (Arabic + some English)
        let rewardKeywords = [
            "ربحت", "فزت", "تهانينا", "تهنينا", "جائزة",
            "جائزه", "جوايز", "جوائز", "مكافأة", "مكافاه",
            "رصيد مجاني", "زيادة الرصيد", "زيادة رصيدك", "زيادة نقاطك",
            "استرداد نقدي", "كاش باك", "cashback",
            "اربح", "سحب على", "فرصة ربح", "فرصه ربح",
            "iphone مجاني", "ايفون مجاني", "جالكسي مجاني",
            "ربح مضمون", "فوز مضمون"
        ]
        
        let freeKeywords = [
            "مجانا", "مجانا 100", "100% مجاناً", "100% مجانا",
            "بدون رسوم", "بدون اي رسوم", "بدون شرط", "بدون شروط",
            "بدون اشتراك", "بدون دفع", "مجانا بالكامل",
            "free", "no fees", "no charges"
        ]
        
        let multiplierKeywords = [
            "ضعف الرصيد", "ضعف نقاطك", "دبل الرصيد", "دبل النقاط",
            "مضاعفة الرصيد", "مضاعفة النقاط", "زيادة 100%", "زيادة 200%",
            "3 اضعاف", "ثلاثة اضعاف", "دبل كاش", "دبل كريدت"
        ]
        
        let limitedTimeKeywords = [
            "لفترة محدودة", "لفتره محدوده", "اليوم فقط",
            "الان فقط", "الفرصة الاخيرة", "الفرصه الاخيره",
            "عرض لفترة محدودة", "لا يفوتك العرض", "سارع بالاستفادة",
            "قبل انتهاء العرض"
        ]
        
        let personalizedBaitKeywords = [
            "حصريا لك", "لك فقط", "عرض خاص لك",
            "تم اختيارك", "اخترناك", "مخصص لك",
            "خاص لعملائنا المميزين", "خاص لعملاء مميزين"
        ]
        
        // MARK: - Count hits per family
        let rewardHits        = countMatches(rewardKeywords)
        let freeHits          = countMatches(freeKeywords)
        let multiplierHits    = countMatches(multiplierKeywords)
        let limitedTimeHits   = countMatches(limitedTimeKeywords)
        let personalizedHits  = countMatches(personalizedBaitKeywords)
        
        let totalHits = rewardHits + freeHits + multiplierHits + limitedTimeHits + personalizedHits
        
        if totalHits == 0 { return }
        
        // Extra flags: percentage and currency (ريال / SAR / %)
        let hasPercent = normalized.contains("%")
        let hasCurrency = normalized.contains("ريال") || normalized.contains("sar")
        
        // MARK: - Scoring logic
        var penalty: Float = 0.15
        
        // More hits → more aggressive / unrealistic marketing
        if totalHits >= 2 {
            penalty += 0.05
        }
        if totalHits >= 4 {
            penalty += 0.05
        }
        
        // Strong combination: big reward + no fees + short time window
        if rewardHits > 0 && freeHits > 0 && limitedTimeHits > 0 {
            penalty += 0.05
        }
        
        // If there is explicit percentage and currency → even more suspicious
        if hasPercent && hasCurrency {
            penalty += 0.05
        }
        
        // Clamp penalty to a reasonable range
        penalty = min(penalty, 0.35)
        
        score -= penalty
        reasons.append("الرسالة تحتوي على عرض مبالغ فيه أو مكافآت/جوائز مع رابط، وهي صياغة شائعة في الرسائل الاحتيالية أو التسويقية المضللة.")
    }
    
    /// Detect suspicious random mixture of Arabic text with many Latin letters and digits.
    /// This often appears in:
    /// - Tracking / campaign links mixed into Arabic
    /// - Obfuscated scam messages
    /// - Copy-pasted spam templates
    ///
    /// We look at:
    /// - Counts of Arabic, Latin, digits
    /// - How often the script switches between them
    /// - Message length (short + very noisy is suspicious)
    private static func analyzeSuspiciousMixOfLanguages(
        in text: String,
        score: inout Float,
        reasons: inout [String]
    ) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let length = trimmed.count
        
        // Very short messages are not useful for this heuristic
        if length < 20 { return }
        
        var arabicCount = 0
        var latinCount  = 0
        var digitCount  = 0
        var otherCount  = 0
        
        // Track how often we jump between Arabic / Latin / digits
        enum ScriptType {
            case arabic, latin, digit, other
        }
        
        var lastScript: ScriptType?
        var scriptSwitches = 0
        
        for scalar in trimmed.unicodeScalars {
            let value = scalar.value
            
            let currentScript: ScriptType
            
            // Arabic block
            if (0x0600...0x06FF).contains(value) || (0x0750...0x077F).contains(value) {
                arabicCount += 1
                currentScript = .arabic
            }
            // Latin letters
            else if ("a"..."z").contains(Character(UnicodeScalar(value) ?? "a")) ||
                        ("A"..."Z").contains(Character(UnicodeScalar(value) ?? "A")) {
                latinCount += 1
                currentScript = .latin
            }
            // Digits (Arabic or Latin)
            else if CharacterSet.decimalDigits.contains(scalar) {
                digitCount += 1
                currentScript = .digit
            } else {
                otherCount += 1
                currentScript = .other
            }
            
            if let last = lastScript, last != currentScript {
                scriptSwitches += 1
            }
            lastScript = currentScript
        }
        
        // Basic density checks
        let arabicRatio = Float(arabicCount) / Float(max(length, 1))
        let latinRatio  = Float(latinCount)  / Float(max(length, 1))
        let digitRatio  = Float(digitCount)  / Float(max(length, 1))
        
        // Heuristic:
        // - Message not too long (to avoid normal long mixed content)
        // - Significant presence of each: Arabic, Latin, digits
        // - Many script switches relative to length
        let isHeavyMix =
            length <= 260 &&
            arabicCount > 10 &&
            latinCount  > 8  &&
            digitCount  > 5  &&
            arabicRatio > 0.20 &&
            latinRatio  > 0.15 &&
            digitRatio  > 0.10 &&
            scriptSwitches > (length / 10)   // many switches for a short text
        
        if !isHeavyMix { return }
        
        // Additional boost if we see a lot of symbols often used in tracking / spam
        let symbolChars = trimmed.filter { "!@#$%^&*=_-+/\\?".contains($0) }
        let hasSpamSymbols = symbolChars.count > 5
        
        var penalty: Float = 0.10
        if hasSpamSymbols {
            penalty += 0.05
        }
        if scriptSwitches > (length / 6) {
            penalty += 0.05
        }
        
        penalty = min(penalty, 0.25)
        
        score -= penalty
        reasons.append("نمط النص يحتوي على خلط غير طبيعي بين العربية والإنجليزية والأرقام ورموز كثيرة في رسالة قصيرة، وهذا سلوك شائع في الرسائل الاحتيالية أو الروابط التتبعية المموّهة.")
    }

    
    /// Detect "money bait" patterns: prizes, cash rewards, refunds, or big amounts
    /// combined with a link. This is a very common scam pattern:
    /// - "You won X SAR / cash prize" + link
    /// - "Refund available" + link
    /// - "Cashback / استرداد نقدي" + link
    ///
    /// Stronger than simple substring search:
    /// - Normalizes Arabic spelling
    /// - Looks for many variants of prize / money wording
    /// - Detects explicit amounts with currency (ريال / SAR)
    /// - Uses scoring based on how strong the bait is
    private static func analyzeMoneyBait(
        in text: String,
        score: inout Float,
        reasons: inout [String]
    ) {
        let normalized = text
            .lowercased()
            .replacingOccurrences(of: "أ", with: "ا")
            .replacingOccurrences(of: "إ", with: "ا")
            .replacingOccurrences(of: "آ", with: "ا")
        
        // MARK: - Link indicators (required for this rule)
        let linkIndicators = [
            "http://", "https://", "www.",
            "bit.ly", "tinyurl.com", "t.co", "s.id"
        ]
        let hasLink = linkIndicators.contains(where: { normalized.contains($0) })
        if !hasLink { return }
        
        // Helper
        func countMatches(_ patterns: [String]) -> Int {
            var hits = 0
            for p in patterns where normalized.contains(p) {
                hits += 1
            }
            return hits
        }
        
        // MARK: - Money / reward wording
        
        // Generic prize / winning vocabulary
        let prizeKeywords = [
            "جائزة", "جائزه", "جوائز", "جوايز",
            "جائزة نقدية", "جائزه نقديه",
            "جائزة مالية", "جائزه ماليه",
            "ربحت", "لقد ربحت", "فزت", "لقد فزت",
            "تهانينا", "تهنينا", "تهنئنا", "تهنئتك",
            "سحب على جائزة", "سحب على جائزه",
            "مسابقة", "مسابقه", "اربح", "فرصة ربح", "فرصه ربح"
        ]
        
        // Direct money / amount wording
        let moneyKeywords = [
            "مبلغ", "مبالغ", "رصيد", "رصيدك", "تعبئة رصيد",
            "ريال", "ريالات", "sar", "sr",
            "نقدي", "مبلغ نقدي", "مبالغ نقدية",
            "تحويل مالي", "مبلغ مالي",
            "حوالة", "حواله", "حوالة مالية",
            "مكافأة", "مكافاه", "bonus", "cash", "cash prize"
        ]
        
        // Refund / cashback wording
        let refundKeywords = [
            "استرداد", "استرداد نقدي", "كاش باك", "cashback",
            "استرجاع المبلغ", "ارجاع المبلغ",
            "لديك مبلغ مسترد", "لديك استرداد",
            "يمكنك استرداد", "استرجاع فلوسك",
            "استرداد الرسوم"
        ]
        
        // Draw / lottery / random selection
        let drawKeywords = [
            "سحب", "سحب عشوائي", "سحب على جوائز",
            "اليانصيب", "يانصيب",
            "تم اختيارك عشوائيا", "تم اختيارك عشوائياً",
            "تم اختيارك من بين العملاء",
            "عميل محظوظ"
        ]
        
        // MARK: - Count hits
        let prizeHits   = countMatches(prizeKeywords)
        let moneyHits   = countMatches(moneyKeywords)
        let refundHits  = countMatches(refundKeywords)
        let drawHits    = countMatches(drawKeywords)
        
        let totalHits = prizeHits + moneyHits + refundHits + drawHits
        if totalHits == 0 { return }
        
        // MARK: - Detect explicit amounts with currency (e.g. 500 ريال, 1000 sar)
        let hasExplicitAmount: Bool = {
            // Look for patterns like: "500 ريال", "1000 sar", "2000 sr"
            let patterns = [
                #"\b\d{2,6}\s*ريال"#,
                #"\b\d{2,6}\s*sar"#,
                #"\b\d{2,6}\s*sr"#
            ]
            for pat in patterns {
                if let regex = try? NSRegularExpression(pattern: pat) {
                    let range = NSRange(location: 0, length: normalized.utf16.count)
                    if regex.firstMatch(in: normalized, range: range) != nil {
                        return true
                    }
                }
            }
            return false
        }()
        
        // MARK: - Scoring logic
        var penalty: Float = 0.15  // base penalty when there is clear money bait + link
        
        // More hits → stronger bait
        if totalHits >= 2 {
            penalty += 0.05
        }
        if totalHits >= 4 {
            penalty += 0.05
        }
        
        // Explicit amount with currency + prize wording = very strong bait
        if hasExplicitAmount && (prizeHits > 0 || drawHits > 0) {
            penalty += 0.05
        }
        
        // Combination of refund + link is also quite suspicious
        if refundHits > 0 && moneyHits > 0 {
            penalty += 0.05
        }
        
        // Prevent over-penalizing from this single rule
        penalty = min(penalty, 0.35)
        
        score -= penalty
        reasons.append("الرسالة تجمع بين مبالغ مالية أو جوائز أو استرداد نقدي مع وجود رابط، وهي صياغة شائعة في رسائل الاحتيال القائمة على إغراء المستخدم بالمال.")
    }

    
    /// Detect noisy, spam-like, or unprofessional stylistic patterns:
    /// - Excessive exclamation or question marks
    /// - Repeated punctuation sequences (!!!, ???, !!??)
    /// - High punctuation density relative to message length
    /// - Dramatic / spammy style commonly seen in fraud campaigns
    private static func analyzeStyleNoise(
        in text: String,
        score: inout Float,
        reasons: inout [String]
    ) {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let length = max(1, t.count)
        
        // Basic counts
        let exCount = t.filter { $0 == "!" }.count
        let qCount  = t.filter { $0 == "?" }.count
        let dotCount = t.filter { $0 == "." }.count
        
        // Suspicious repeated patterns
        let repeatedPatterns = [
            "!!!", "????", "??!!", "!!??", "!!!??", "??!!??",
            ".....", "......"
        ]
        
        let repeatedHit = repeatedPatterns.contains(where: { t.contains($0) })
        
        // Density ratio (punctuation per character)
        let punctuationChars = t.filter { "!?,.;:".contains($0) }.count
        let density = Float(punctuationChars) / Float(length)
        
        // Score accumulator
        var localPenalty: Float = 0.0
        
        // MARK: - Basic thresholds
        if exCount >= 3 {
            localPenalty += 0.05
            reasons.append("الرسالة تحتوي على عدد كبير من علامات التعجب بشكل مبالغ فيه، وهذا نمط غير رسمي قد يشير لرسالة احتيالية.")
        }
        
        if qCount >= 3 {
            localPenalty += 0.05
            reasons.append("الرسالة تحتوي على عدد غير طبيعي من علامات الاستفهام، وهو أسلوب غير معتاد في الرسائل الرسمية.")
        }
        
        // MARK: - Repeated patterns (!!!, ????, .....)
        if repeatedHit {
            localPenalty += 0.05
            reasons.append("الرسالة تحتوي على تكرار مبالغ فيه للعلامات مثل !!! أو ???، وهي علامة شائعة في الرسائل الاحتيالية.")
        }
        
        // MARK: - Density check
        // High punctuation density in a short message = suspicious
        if density > 0.10 {
            localPenalty += 0.05
            reasons.append("هناك كثافة عالية من علامات الترقيم مقارنة بطول الرسالة، مما يدل على أسلوب غير مهني أو مضلل.")
        }
        
        if density > 0.20 {
            localPenalty += 0.05
            reasons.append("الرسالة تستخدم علامات بشكل مفرط للغاية، وهذا سلوك شائع في الرسائل الاحتيالية الموجهة للعامة.")
        }
        
        // Cap penalty
        localPenalty = min(localPenalty, 0.20)
        
        score -= localPenalty
    }

    
    /// Advanced: analyze consistency between mentioned official brands and domains.
    /// Example: message mentions "أبشر" but link is not from absher.gov.sa or absher.sa.
    private static func analyzeOfficialBrandConsistency(
        in text: String,
        urls: [URLInfo],
        score: inout Float,
        reasons: inout [String]
    ) {
        guard !urls.isEmpty else { return }
        
        let lowerText = text.lowercased()
        let brands = knownTrustedBrands()
        
        // Detect which brands are mentioned in the message.
        let mentionedBrands = brands.filter { brand in
            brand.keywords.contains(where: { keyword in
                lowerText.contains(keyword.lowercased())
            })
        }
        
        guard !mentionedBrands.isEmpty else { return }
        
        // Build a map of normalized hosts existing in URLs for quick lookup.
        let normalizedHosts = urls.compactMap { $0.normalizedHost }
        
        for brand in mentionedBrands {
            var hasOfficialDomain = false
            var hasSuspiciousBrandDomain = false
            
            for host in normalizedHosts {
                if brand.officialDomains.contains(where: { host == $0.lowercased() }) {
                    hasOfficialDomain = true
                } else if host.containsAny(of: brand.keywords.map { $0.lowercased() }) {
                    // Host contains brand keyword but is not exactly official domain.
                    hasSuspiciousBrandDomain = true
                }
            }
            
            if hasOfficialDomain {
                // Small positive adjustment: brand name matches official domain.
                score += 0.05
                reasons.append("الرسالة تذكر \(brand.displayName) والرابط يبدو من أحد نطاقاتها الرسمية، ومع ذلك يفضل التحقق من العنوان يدويًا.")
            }
            
            if hasSuspiciousBrandDomain && !hasOfficialDomain {
                // Strong negative adjustment: brand keyword in a non-official domain.
                score -= 0.25
                reasons.append("الرسالة تذكر \(brand.displayName) لكن الرابط لا يطابق نطاقاتها الرسمية، وهذا مؤشر قوي على محاولة انتحال.")
            }
        }
    }
    
   

    
    /// Build a single summary string describing overall link safety feeling.
    private static func buildLinkStatusText(urls: [URLInfo], linkReasons: [String], score: Float) -> String {
        if urls.isEmpty {
            return "لم نكتشف أي روابط في هذه الرسالة. يبقى الحذر مطلوبًا عند مشاركة أي بيانات شخصية."
        }
        
        let count = urls.count
        let countText: String
        switch count {
        case 1:
            countText = "تم العثور على رابط واحد في هذه الرسالة. "
        case 2:
            countText = "تم العثور على رابطين في هذه الرسالة. "
        default:
            countText = "تم العثور على \(count) روابط في هذه الرسالة. "
        }
        
        let statusDetail: String
        switch score {
        case 0.0..<0.25:
            statusDetail = "المؤشرات الحالية قوية على أن الروابط غير آمنة أو احتيالية، تجنب زيارتها تمامًا."
        case 0.25..<0.5:
            statusDetail = "هناك عدة إشارات مريبة في الروابط الموجودة في الرسالة، لا تضغط عليها مباشرة."
        case 0.5..<0.75:
            statusDetail = "الروابط قد تكون صحيحة أو مزيفة؛ يفضّل الوصول لنفس الخدمة عبر الموقع الرسمي مباشرة من المتصفح."
        case 0.75..<0.95:
            statusDetail = "لم نكتشف علامات احتيالية قوية في الروابط نفسها، لكن لا يزال من الأفضل فتح المواقع عبر القنوات الرسمية."
        default:
            statusDetail = "الروابط تبدو عادية من ناحية النص، لكن الفحص الآلي لا يغني عن تأكدك بنفسك من عنوان الموقع."
        }
        
        return countText + statusDetail
    }
    /// Known trusted brands and their official domains.
    /// You can extend this list later (banks, telecom, etc.).
    private static func knownTrustedBrands() -> [TrustedBrand] {
        return [
            TrustedBrand(
                displayName: "أبشر",
                keywords: ["ابشر", "absher"],
                officialDomains: ["absher.sa", "absher.gov.sa"]
            ),
            TrustedBrand(
                displayName: "نفاذ",
                keywords: ["نفاذ", "nafath"],
                officialDomains: ["nafath.sa"]
            ),
            TrustedBrand(
                displayName: "توكلنا",
                keywords: ["توكلنا", "tawakkalna"],
                officialDomains: ["tawakkalna.sdaia.gov.sa", "tawakkalna.gov.sa"]
            ),
            TrustedBrand(
                displayName: "مدى",
                keywords: ["mada", "مدى"],
                officialDomains: ["mada.com.sa", "mada.sa"]
            ),
            TrustedBrand(
                displayName: "سداد",
                keywords: ["saddad", "سداد", "sadad"],
                officialDomains: ["sadad.com.sa"]
            ),
            TrustedBrand(
                displayName: "البنك الأهلي السعودي",
                keywords: ["البنك الأهلي", "الاهلي", "snb", "alahli"],
                officialDomains: ["alahli.com", "alahli.com.sa"]
            ),
            TrustedBrand(
                displayName: "مصرف الراجحي",
                keywords: ["الراجحي", "rajhi"],
                officialDomains: ["alrajhibank.com.sa"]
            ),
            TrustedBrand(
                displayName: "بنك الرياض",
                keywords: ["بنك الرياض", "riyad"],
                officialDomains: ["riyadbank.com", "riyadbank.com.sa"]
            ),
            TrustedBrand(
                displayName: "مصرف الإنماء",
                keywords: ["الانماء", "alinma"],
                officialDomains: ["alinma.com", "alinma.com.sa"]
            ),
            TrustedBrand(
                displayName: "بنك البلاد",
                keywords: ["بنك البلاد", "albilad"],
                officialDomains: ["bankalbilad.com", "bankalbilad.com.sa"]
            ),
            TrustedBrand(
                displayName: "بنك الجزيرة",
                keywords: ["بنك الجزيرة", "aljazira"],
                officialDomains: ["bankaljazira.com", "bankaljazira.com.sa"]
            ),
            TrustedBrand(
                displayName: "ساب",
                keywords: ["ساب", "sabb"],
                officialDomains: ["sabb.com", "sabb.com.sa"]
            ),
            TrustedBrand(
                displayName: "البنك السعودي للاستثمار",
                keywords: ["الاستثمار", "saib"],
                officialDomains: ["saib.com.sa"]
            ),
            TrustedBrand(
                displayName: "بنك الخليج الدولي",
                keywords: ["بنك الخليج", "gib"],
                officialDomains: ["gib.com.sa"]
            ),
            TrustedBrand(
                displayName: "STC",
                keywords: ["stc", "اس تي سي", "إس تي سي"],
                officialDomains: ["stc.com.sa"]
            ),
            TrustedBrand(
                displayName: "Mobily",
                keywords: ["mobily", "موبايلي"],
                officialDomains: ["mobily.com.sa"]
            ),
            TrustedBrand(
                displayName: "Zain KSA",
                keywords: ["زين", "zain"],
                officialDomains: ["sa.zain.com"]
            ),
            TrustedBrand(
                displayName: "Virgin Mobile KSA",
                keywords: ["virgin", "فيرجن"],
                officialDomains: ["virginmobile.sa"]
            ),
            TrustedBrand(
                displayName: "Lebara KSA",
                keywords: ["lebara", "ليبارا", "لبارا"],
                officialDomains: ["lebara.sa"]
            ),
            TrustedBrand(
                displayName: "البريد السعودي SPL",
                keywords: ["البريد السعودي", "spl", "البريد"],
                officialDomains: ["splonline.com.sa"]
            ),
            TrustedBrand(
                displayName: "العنوان الوطني",
                keywords: ["العنوان الوطني", "national address"],
                officialDomains: ["address.gov.sa", "splonline.com.sa"]
            ),
            TrustedBrand(
                displayName: "وزارة الداخلية السعودية",
                keywords: ["وزارة الداخلية", "moi"],
                officialDomains: ["moi.gov.sa"]
            ),
            TrustedBrand(
                displayName: "وزارة الصحة السعودية",
                keywords: ["وزارة الصحة", "moh"],
                officialDomains: ["moh.gov.sa"]
            ),
            TrustedBrand(
                displayName: "وزارة التعليم السعودية",
                keywords: ["وزارة التعليم", "moe"],
                officialDomains: ["moe.gov.sa"]
            ),
            TrustedBrand(
                displayName: "وزارة الموارد البشرية",
                keywords: ["الموارد البشرية", "hrsd", "العمل والتنمية"],
                officialDomains: ["hrsd.gov.sa", "mlsd.gov.sa"]
            ),
            TrustedBrand(
                displayName: "وزارة التجارة",
                keywords: ["وزارة التجارة", "mci"],
                officialDomains: ["mc.gov.sa", "mci.gov.sa"]
            ),
            TrustedBrand(
                displayName: "منصة قوى",
                keywords: ["قوى", "qiwa"],
                officialDomains: ["qiwa.sa"]
            ),
            TrustedBrand(
                displayName: "منصة مدد",
                keywords: ["مدد", "mudad"],
                officialDomains: ["mudad.com.sa"]
            ),
            TrustedBrand(
                displayName: "التأمينات الاجتماعية GOSI",
                keywords: ["التأمينات", "gosi"],
                officialDomains: ["gosi.gov.sa"]
            ),
            TrustedBrand(
                displayName: "هدف HRDF",
                keywords: ["هدف", "hrdf", "taqat"],
                officialDomains: ["hrdf.org.sa", "taqat.sa"]
            ),
            TrustedBrand(
                displayName: "منصة مسار",
                keywords: ["مسار", "masar"],
                officialDomains: ["masar.sa"]
            ),
            TrustedBrand(
                displayName: "منصة اعتماد",
                keywords: ["اعتماد", "etimad"],
                officialDomains: ["etimad.sa"]
            ),
            TrustedBrand(
                displayName: "منصة إحكام",
                keywords: ["احكام", "ihkam"],
                officialDomains: ["ehkaam.sa", "ihkam.sa"]
            ),
            TrustedBrand(
                displayName: "منصة إيجار",
                keywords: ["ايجار", "ejar"],
                officialDomains: ["ejar.sa"]
            ),
            TrustedBrand(
                displayName: "منصة بلدي",
                keywords: ["بلدي", "balady"],
                officialDomains: ["balady.gov.sa"]
            ),
            TrustedBrand(
                displayName: "منصة سكني",
                keywords: ["سكني", "sakani"],
                officialDomains: ["sakani.sa"]
            ),
            TrustedBrand(
                displayName: "منصة مدرستي",
                keywords: ["مدرستي", "madrasati"],
                officialDomains: ["madrasati.sa"]
            ),
            TrustedBrand(
                displayName: "منصة فارس",
                keywords: ["فارس", "fars"],
                officialDomains: ["sshr.moe.gov.sa"]
            ),
            TrustedBrand(
                displayName: "منصة صحتي",
                keywords: ["صحتي", "sehhati", "sehhaty"],
                officialDomains: ["sehaty.sa", "sehhaty.sa"]
            ),
            TrustedBrand(
                displayName: "المنصة الوطنية الموحدة",
                keywords: ["منصة وطنية", "نفاذ الوطني", "national platform"],
                officialDomains: ["my.gov.sa"]
            ),
            TrustedBrand(
                displayName: "منصة التأشيرات",
                keywords: ["التأشيرات", "enjaz"],
                officialDomains: ["visa.mofa.gov.sa", "enjazit.com.sa"]
            ),
            TrustedBrand(
                displayName: "الهيئة السعودية للبيانات والذكاء الاصطناعي SDAIA",
                keywords: ["sdaia", "سدايا"],
                officialDomains: ["sdaia.gov.sa"]
            ),
            TrustedBrand(
                displayName: "شركة نجم",
                keywords: ["نجم", "najm"],
                officialDomains: ["najm.sa"]
            ),
            TrustedBrand(
                displayName: "الخطوط السعودية Saudia",
                keywords: ["الخطوط السعودية", "saudia"],
                officialDomains: ["saudia.com"]
            ),
            TrustedBrand(
                displayName: "طيران ناس Flynas",
                keywords: ["طيران ناس", "flynas"],
                officialDomains: ["flynas.com"]
            ),
            TrustedBrand(
                displayName: "طيران أديل Flyadeal",
                keywords: ["طيران أديل", "flyadeal"],
                officialDomains: ["flyadeal.com"]
            ),
            TrustedBrand(
                displayName: "الخطوط الحديدية السعودية SAR",
                keywords: ["الخطوط الحديدية", "sar"],
                officialDomains: ["sar.com.sa"]
            ),
            TrustedBrand(
                displayName: "سابتكو SAPTCO",
                keywords: ["سابتكو", "saptco"],
                officialDomains: ["saptco.com.sa"]
            ),
            TrustedBrand(
                displayName: "كريم Careem",
                keywords: ["كريم", "careem"],
                officialDomains: ["careem.com"]
            ),
            TrustedBrand(
                displayName: "أوبر Uber",
                keywords: ["اوبر", "uber"],
                officialDomains: ["uber.com"]
            ),
            TrustedBrand(
                displayName: "Jeeny",
                keywords: ["jeeny", "جيني"],
                officialDomains: ["jeeny.me"]
            ),
            TrustedBrand(
                displayName: "هانقرستيشن HungerStation",
                keywords: ["هانقرستيشن", "hungerstation"],
                officialDomains: ["hungerstation.com"]
            ),
            TrustedBrand(
                displayName: "جاهز Jahez",
                keywords: ["جاهز", "jahez"],
                officialDomains: ["jahez.net"]
            ),
            TrustedBrand(
                displayName: "مرسول Mrsool",
                keywords: ["مرسول", "mrsool"],
                officialDomains: ["mrsool.co"]
            ),
            TrustedBrand(
                displayName: "طلبات Talabat",
                keywords: ["طلبات", "talabat"],
                officialDomains: ["talabat.com"]
            ),
            TrustedBrand(
                displayName: "ToYou",
                keywords: ["toyou", "تويو"],
                officialDomains: ["toyou.io"]
            ),
            TrustedBrand(
                displayName: "Amazon",
                keywords: ["amazon"],
                officialDomains: ["amazon.com", "amazon.sa"]
            ),
            TrustedBrand(
                displayName: "Noon",
                keywords: ["noon", "نون"],
                officialDomains: ["noon.com"]
            ),
            TrustedBrand(
                displayName: "جرير Jarir",
                keywords: ["jarir", "جرير"],
                officialDomains: ["jarir.com"]
            ),
            TrustedBrand(
                displayName: "اكسترا Extra",
                keywords: ["extra", "اكسترا"],
                officialDomains: ["extra.com"]
            ),
            TrustedBrand(
                displayName: "كارفور Carrefour",
                keywords: ["carrefour", "كارفور"],
                officialDomains: ["carrefourksa.com"]
            ),
            TrustedBrand(
                displayName: "اسواق التميمي Tamimi Markets",
                keywords: ["tamimi", "التميمي"],
                officialDomains: ["tamimimarkets.com"]
            ),
            TrustedBrand(
                displayName: "بندة Panda",
                keywords: ["panda", "بندة"],
                officialDomains: ["pandati.sa", "panda.com.sa"]
            ),
            TrustedBrand(
                displayName: "أرامكس Aramex",
                keywords: ["aramex", "أرامكس"],
                officialDomains: ["aramex.com"]
            ),
            TrustedBrand(
                displayName: "سمسا SMSA",
                keywords: ["smsa", "سمسا"],
                officialDomains: ["smsaexpress.com"]
            ),
            TrustedBrand(
                displayName: "DHL",
                keywords: ["dhl"],
                officialDomains: ["dhl.com"]
            ),
            TrustedBrand(
                displayName: "FedEx",
                keywords: ["fedex"],
                officialDomains: ["fedex.com"]
            ),
            TrustedBrand(
                displayName: "UPS",
                keywords: ["ups"],
                officialDomains: ["ups.com"]
            ),
            TrustedBrand(
                displayName: "Apple",
                keywords: ["apple", "ابل"],
                officialDomains: ["apple.com", "icloud.com"]
            ),
            TrustedBrand(
                displayName: "Google",
                keywords: ["google", "قوقل"],
                officialDomains: ["google.com"]
            ),
            TrustedBrand(
                displayName: "Microsoft",
                keywords: ["microsoft", "مايكروسوفت"],
                officialDomains: ["microsoft.com", "live.com"]
            ),
            TrustedBrand(
                displayName: "Meta (Facebook)",
                keywords: ["facebook", "فيسبوك"],
                officialDomains: ["facebook.com"]
            ),
            TrustedBrand(
                displayName: "Instagram",
                keywords: ["instagram", "انستقرام"],
                officialDomains: ["instagram.com"]
            ),
            TrustedBrand(
                displayName: "WhatsApp",
                keywords: ["whatsapp", "واتساب"],
                officialDomains: ["whatsapp.com"]
            ),
            TrustedBrand(
                displayName: "X (Twitter)",
                keywords: ["twitter", "تويتر", "x.com"],
                officialDomains: ["twitter.com", "x.com"]
            ),
            TrustedBrand(
                displayName: "Snapchat",
                keywords: ["snapchat", "سناب"],
                officialDomains: ["snapchat.com"]
            ),
            TrustedBrand(
                displayName: "Telegram",
                keywords: ["telegram", "تيليجرام", "تلقرام"],
                officialDomains: ["telegram.org"]
            ),
            TrustedBrand(
                displayName: "TikTok",
                keywords: ["tiktok", "تيك توك"],
                officialDomains: ["tiktok.com"]
            ),
            TrustedBrand(
                displayName: "YouTube",
                keywords: ["youtube", "يوتيوب"],
                officialDomains: ["youtube.com"]
            ),
            TrustedBrand(
                displayName: "PayPal",
                keywords: ["paypal", "بايبال"],
                officialDomains: ["paypal.com"]
            ),
            TrustedBrand(
                displayName: "Stripe",
                keywords: ["stripe"],
                officialDomains: ["stripe.com"]
            ),
            TrustedBrand(
                displayName: "HyperPay",
                keywords: ["hyperpay"],
                officialDomains: ["hyperpay.com"]
            ),
            TrustedBrand(
                displayName: "Tap Payments",
                keywords: ["tap", "تاب"],
                officialDomains: ["tap.company"]
            ),
            TrustedBrand(
                displayName: "STC Pay",
                keywords: ["stc pay", "اس تي سي باي"],
                officialDomains: ["stcpay.com.sa"]
            ),
            TrustedBrand(
                displayName: "Apple Pay",
                keywords: ["apple pay"],
                officialDomains: ["apple.com"]
            ),
            TrustedBrand(
                displayName: "Google Pay",
                keywords: ["google pay"],
                officialDomains: ["pay.google.com"]
            ),
            TrustedBrand(
                displayName: "Mada Pay",
                keywords: ["mada pay"],
                officialDomains: ["mada.com.sa"]
            ),
            TrustedBrand(
                displayName: "وزارة الاتصالات وتقنية المعلومات MCIT",
                keywords: ["وزارة الاتصالات", "mcit"],
                officialDomains: ["mcit.gov.sa"]
            ),
            TrustedBrand(
                displayName: "NIC.sa",
                keywords: ["nic.sa", "مركز المعلومات الوطني"],
                officialDomains: ["nic.sa"]
            ),
            TrustedBrand(
                displayName: "شركة علم Elm",
                keywords: ["elm", "علم"],
                officialDomains: ["elm.sa"]
            ),
            TrustedBrand(
                displayName: "البنك المركزي السعودي",
                keywords: ["ساما", "البنك المركزي"],
                officialDomains: ["sama.gov.sa", "samacares.sa"]
            ),
            TrustedBrand(
                displayName: "تداول Tadawul",
                keywords: ["tadawul", "تداول"],
                officialDomains: ["saudiexchange.sa", "tadawul.com.sa"]
            ),
            TrustedBrand(
                displayName: "هيئة الزكاة والضريبة والجمارك ZATCA",
                keywords: ["zatca", "هيئة الزكاة", "الزكاة والدخل"],
                officialDomains: ["zatca.gov.sa", "gazt.gov.sa"]
            ),
            TrustedBrand(
                displayName: "منشآت Monshaat",
                keywords: ["منشآت", "monshaat"],
                officialDomains: ["monshaat.gov.sa"]
            ),
            TrustedBrand(
                displayName: "هيئة الحكومة الرقمية",
                keywords: ["الحكومة الرقمية"],
                officialDomains: ["dga.gov.sa"]
            ),
            TrustedBrand(
                displayName: "الهيئة السعودية للهلال الأحمر",
                keywords: ["الهلال الأحمر"],
                officialDomains: ["srca.gov.sa"]
            ),
            TrustedBrand(
                displayName: "الدفاع المدني السعودي",
                keywords: ["الدفاع المدني"],
                officialDomains: ["998.gov.sa"]
            ),
            TrustedBrand(
                displayName: "Absher Business",
                keywords: ["absher business", "ابشر اعمال"],
                officialDomains: ["absherbusiness.sa", "absher.sa"]
            ),
            TrustedBrand(
                displayName: "Saudi Pass (example)",
                keywords: ["saudi pass", "هوية رقمية"],
                officialDomains: ["nidp.gov.sa", "my.gov.sa"]
            )
        ]
    }
}

// MARK: - Small helpers

private extension String {
    /// Check if string contains any of given substrings.
    func containsAny(of candidates: [String]) -> Bool {
        for c in candidates {
            if self.contains(c) { return true }
        }
        return false
    }
}
