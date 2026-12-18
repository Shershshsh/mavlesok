import Foundation
import MavlessokCore
import Testing

@Suite("RoutingRules, Normalizers, RuleSetRegistry, and Store")
struct RoutingRulesTests {
    // MARK: - DomainNormalizer & addDomain

    @Test("DomainNormalizer normalizes URLs, prefixes, ports, paths, and valid labels")
    func test_normalize_domain() throws {
        #expect(try DomainNormalizer.normalize("https://www.youtube.com/watch?v=abc") == "youtube.com")
        #expect(try DomainNormalizer.normalize("http://www.youtube.com/watch?v=abc") == "youtube.com")
        #expect(try DomainNormalizer.normalize("domain:youtube.com") == "youtube.com")
        #expect(try DomainNormalizer.normalize("full:youtube.com") == "youtube.com")
        #expect(try DomainNormalizer.normalize("full:https://WWW.YouTube.com:443/x") == "youtube.com")
        #expect(try DomainNormalizer.normalize("  DOMAIN:http://www.Example.COM:8080/path?a=1#b  ") == "example.com")
        #expect(try DomainNormalizer.normalize("https://login.microsoft.com:443/auth") == "login.microsoft.com")
        #expect(try DomainNormalizer.normalize("youtube.com?utm=foo#section") == "youtube.com")
        #expect(try DomainNormalizer.normalize("youtube.com#section") == "youtube.com")
        #expect(try DomainNormalizer.normalize("my_sub-1.example.co.uk") == "my_sub-1.example.co.uk")
        #expect(try DomainNormalizer.normalize(".local") == ".local")
    }

    @Test("DomainNormalizer rejects empty, dotless, and invalid-character domains")
    func test_invalid_domains() throws {
        let emptyCases = ["", "   ", "\t\n", "https://", "http://", "domain:", "full:https://www.", "www."]
        for sample in emptyCases {
            #expect(throws: RoutingRuleError.emptyDomain) {
                _ = try DomainNormalizer.normalize(sample)
            }
        }

        let dotlessCases = ["localhost", "intranet", "ftp://youtube.com", "domain:domain:https://example.com"]
        for sample in dotlessCases {
            #expect(throws: RoutingRuleError.self) {
                _ = try DomainNormalizer.normalize(sample)
            }
        }

        let invalidCharCases = [
            "you tube.com",
            "пример.рф",
            "exa$mple.com",
            "foo@bar.com",
            "a,b.com",
            ".",
            "..",
            "...",
            "https://.",
            "domain:..",
            "foo..bar.com",
            "example.com."
        ]
        for sample in invalidCharCases {
            #expect(throws: RoutingRuleError.self) {
                _ = try DomainNormalizer.normalize(sample)
            }
        }
    }

    @Test("RoutingRules.addDomain, addGeoRule, addProcess, and validated() enforce validation and deduplication")
    func test_add_rules_and_validated() throws {
        var rules = RoutingRules.default
        try rules.addDomain("https://www.YouTube.com/watch?v=1")
        #expect(rules.domains == ["youtube.com"])
        #expect(throws: RoutingRuleError.duplicateDomain("youtube.com")) {
            try rules.addDomain("domain:youtube.com")
        }

        #expect(throws: RoutingRuleError.duplicateGeoRule("russia_pack")) {
            try rules.addGeoRule("RUSSIA_PACK")
        }
        try rules.addGeoRule("  GeoSite:NetFlix  ")
        #expect(rules.geoRules == ["russia_pack", "geosite:netflix"])
        #expect(throws: RoutingRuleError.duplicateGeoRule("geosite:netflix")) {
            try rules.addGeoRule("geosite:NETFLIX")
        }

        try rules.addProcess("Python")
        try rules.addProcess("python") // case-sensitive: distinct process name on Darwin Xray
        #expect(rules.processes == ["Python", "python"])
        #expect(throws: RoutingRuleError.duplicateProcess("Python")) {
            try rules.addProcess("  Python  ")
        }

        let unnormalized = RoutingRules(
            routingMode: .rule,
            domains: ["full:https://WWW.YouTube.com:443/x", "youtube.com", "example.org"],
            geoRules: ["Telegram_Combo", "telegram_combo", "GeoIP:RU"],
            processes: ["  Python  ", "Python", "python"]
        )
        let validated = try unnormalized.validated()
        #expect(validated.domains == ["youtube.com", "example.org"])
        #expect(validated.geoRules == ["telegram_combo", "geoip:ru"])
        #expect(validated.processes == ["Python", "python"])

        let spec = GeoRuleSetSpec(kind: "geosite", name: "netflix")
        #expect(spec.tag == "geosite-netflix")
        #expect(spec.xrayRuleValue == "geosite:netflix")
        #expect(spec.srsURLString == "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-netflix.srs")
    }

    // MARK: - GeoRuleValidator

    @Test("GeoRuleValidator recognizes built-in presets and normalizes valid geosite/geoip rules")
    func test_geo_rule_validator_valid_cases() throws {
        #expect(GeoRuleValidator.isValidGeoRuleEntry("russia_pack"))
        #expect(GeoRuleValidator.isValidGeoRuleEntry("  RUSSIA_PACK  "))
        #expect(GeoRuleValidator.isValidGeoRuleEntry("telegram_combo"))
        #expect(GeoRuleValidator.isValidGeoRuleEntry("  Telegram_Combo "))
        #expect(GeoRuleValidator.isValidGeoRuleEntry("discord_combo"))
        #expect(GeoRuleValidator.isValidGeoRuleEntry("geosite:google"))
        #expect(GeoRuleValidator.isValidGeoRuleEntry("geosite:category-ads-all"))
        #expect(GeoRuleValidator.isValidGeoRuleEntry("  GeoSite:NetFlix  "))
        #expect(GeoRuleValidator.isValidGeoRuleEntry("GeoIP:RU"))

        let netflix = try GeoRuleValidator.normalizeAndValidate("  GeoSite:NetFlix  ")
        #expect(netflix.kind == "geosite")
        #expect(netflix.name == "netflix")
        #expect(netflix.tag == "geosite-netflix")

        let ru = try GeoRuleValidator.geoRuleSetSpec(for: "GeoIP:RU")
        #expect(ru.kind == "geoip")
        #expect(ru.name == "ru")
        #expect(ru.tag == "geoip-ru")

        let ads = try GeoRuleValidator.geoRuleSetSpec(for: "GeoSite:Category-Ads-All")
        #expect(ads.kind == "geosite")
        #expect(ads.name == "category-ads-all")
        #expect(ads.tag == "geosite-category-ads-all")

        let google = try GeoRuleValidator.geoRuleSetSpec(for: "GEOSITE:GOOGLE")
        #expect(google.kind == "geosite")
        #expect(google.name == "google")
        #expect(google.tag == "geosite-google")

        let atRule = try GeoRuleValidator.normalizeAndValidate("geosite:google@cn.1_2-3")
        #expect(atRule.tag == "geosite-google@cn.1_2-3")

        let digitStart = try GeoRuleValidator.normalizeAndValidate("geosite:360")
        #expect(digitStart.tag == "geosite-360")

        let maxLenName = String(repeating: "a", count: 80)
        let maxLenSpec = try GeoRuleValidator.normalizeAndValidate("geosite:\(maxLenName)")
        #expect(maxLenSpec.name == maxLenName)
        #expect(maxLenSpec.tag == "geosite-\(maxLenName)")

        let parsedTelegram = try GeoRuleValidator.parseEntry(" Telegram_Combo ")
        #expect(parsedTelegram == .telegramCombo)
        #expect(parsedTelegram.normalizedEntry == "telegram_combo")
        #expect(parsedTelegram.associatedRuleSetSpec?.tag == "geosite-telegram")

        let parsedRussia = try GeoRuleValidator.parseEntry("RUSSIA_PACK")
        #expect(parsedRussia == .russiaPack)
        #expect(parsedRussia.associatedRuleSetSpec == nil)
    }

    @Test("GeoRuleValidator rejects invalid kinds, lengths, leading chars, and forbidden characters")
    func test_geo_rule_validator_invalid_cases() throws {
        let tooLongName = String(repeating: "a", count: 81)
        let invalidEntries = [
            "",
            "   ",
            "geosite:",
            "geoip:",
            "domain:example.com",
            "ip:ru",
            "netflix",
            "geosite:-ads",
            "geosite:_ads",
            "geosite:.ads",
            "geosite:@ads",
            "geosite:foo/bar",
            "geosite:foo bar",
            "geosite:foo:bar",
            "geosite:foo!bar",
            "geosite:яндекс",
            "geosite :netflix",
            "geosite: netflix",
            "geosite:\(tooLongName)"
        ]

        for entry in invalidEntries {
            #expect(!GeoRuleValidator.isValidGeoRuleEntry(entry))
            #expect(throws: RoutingRuleError.self) {
                _ = try GeoRuleValidator.normalizeAndValidate(entry)
            }
            #expect(throws: RoutingRuleError.self) {
                _ = try GeoRuleValidator.geoRuleSetSpec(for: entry)
            }
        }

        // Combo/pack keywords are valid geo_rules entries, but not <kind>:<name> rule-set specs.
        for keyword in ["russia_pack", "telegram_combo", "discord_combo"] {
            #expect(GeoRuleValidator.isValidGeoRuleEntry(keyword))
            #expect(throws: RoutingRuleError.self) {
                _ = try GeoRuleValidator.geoRuleSetSpec(for: keyword)
            }
        }
    }

    // MARK: - RuleSetRegistry & RuleSetClassification

    @Test("RuleSetRegistry is idempotent for identical entries, throws on conflict, and sorts deterministically")
    func test_rule_set_registry_dedup_conflict_and_order() throws {
        var registry = RuleSetRegistry()

        let telegram = RuleSetEntry(tag: "geosite-telegram", path: "/tmp/geo/geosite-telegram.srs", format: "binary")
        let discord = RuleSetEntry(tag: "geosite-discord", path: "/tmp/geo/geosite-discord.srs", format: "binary")
        let inside = RuleSetEntry(tag: "inside-pack", path: "/tmp/inside.json", format: "source")
        let geoipRU = RuleSetEntry(tag: "geoip-ru", path: "/tmp/geo/geoip-ru.srs", format: "binary")

        try registry.register(telegram)
        try registry.register(inside)
        try registry.register(discord)
        try registry.register(geoipRU)
        // Idempotent duplicate registration with identical path and format
        try registry.register(telegram)

        #expect(registry.orderedEntries == [geoipRU, discord, telegram, inside])

        let conflictingPath = RuleSetEntry(tag: "geosite-telegram", path: "/other/geosite-telegram.srs", format: "binary")
        #expect(throws: RoutingRuleError.ruleSetConflict(tag: "geosite-telegram")) {
            try registry.register(conflictingPath)
        }

        let conflictingFormat = RuleSetEntry(tag: "geosite-telegram", path: "/tmp/geo/geosite-telegram.srs", format: "source")
        #expect(throws: RoutingRuleError.ruleSetConflict(tag: "geosite-telegram")) {
            try registry.register(conflictingFormat)
        }
    }

    @Test("RuleSetClassification identifies optional tags accurately")
    func test_rule_set_classification() {
        #expect(RuleSetClassification.isOptionalTag("geosite-category-ads-all"))
        #expect(RuleSetClassification.isOptionalTag("geosite-telegram"))
        #expect(RuleSetClassification.isOptionalTag("geosite-discord"))

        #expect(!RuleSetClassification.isOptionalTag("geosite-netflix"))
        #expect(!RuleSetClassification.isOptionalTag("geosite-google"))
        #expect(!RuleSetClassification.isOptionalTag("geoip-ru"))
        #expect(!RuleSetClassification.isOptionalTag("inside-pack"))
        #expect(!RuleSetClassification.isOptionalTag("outside-pack"))
        #expect(!RuleSetClassification.isOptionalTag(""))
    }

    // MARK: - ProcessRuleValidator

    @Test("ProcessRuleValidator preserves exact case, allows macOS names without .exe, and rejects / and control chars")
    func test_process_rule_validator() throws {
        #expect(try ProcessRuleValidator.normalizeProcess("Telegram") == "Telegram")
        #expect(try ProcessRuleValidator.normalizeProcess("  Telegram Lite  ") == "Telegram Lite")
        #expect(try ProcessRuleValidator.normalizeProcess("Discord Helper (Renderer)") == "Discord Helper (Renderer)")
        #expect(try ProcessRuleValidator.normalizeProcess("Python") == "Python")
        #expect(try ProcessRuleValidator.normalizeProcess("python") == "python")
        #expect(try ProcessRuleValidator.normalizeProcess("curl") == "curl")
        #expect(try ProcessRuleValidator.normalizeProcess("legacy.exe") == "legacy.exe")

        #expect(throws: RoutingRuleError.emptyProcessName) {
            _ = try ProcessRuleValidator.normalizeProcess("")
        }
        #expect(throws: RoutingRuleError.emptyProcessName) {
            _ = try ProcessRuleValidator.normalizeProcess("   ")
        }

        let slashCases = ["/", "/Applications/Telegram.app/Contents/MacOS/Telegram", "foo/bar", "self/"]
        for sample in slashCases {
            #expect(throws: RoutingRuleError.self) {
                _ = try ProcessRuleValidator.normalizeProcess(sample)
            }
        }

        // Reject all C0 (0x00...0x1F) and DEL (0x7F) control characters anywhere in the string.
        for code in Array(0x00...0x1F) + [0x7F] {
            let scalar = try #require(UnicodeScalar(code))
            let char = String(scalar)
            #expect(throws: RoutingRuleError.self) {
                _ = try ProcessRuleValidator.normalizeProcess("App\(char)Name")
            }
            #expect(throws: RoutingRuleError.self) {
                _ = try ProcessRuleValidator.normalizeProcess("App\(char)")
            }
        }

        #expect(ProcessRuleValidator.presetProcesses(for: "telegram_combo") == ["Telegram", "Telegram Lite"])
        #expect(ProcessRuleValidator.presetProcesses(for: " Telegram_Combo ") == ["Telegram", "Telegram Lite"])
        #expect(
            ProcessRuleValidator.presetProcesses(for: "discord_combo") == [
                "Discord",
                "Discord Helper",
                "Discord Helper (Renderer)",
                "Discord Helper (GPU)",
                "Discord Helper (Plugin)"
            ]
        )
        #expect(ProcessRuleValidator.presetProcesses(for: "russia_pack") == [])
        #expect(ProcessRuleValidator.presetProcesses(for: "geosite:google") == [])
    }

    @Test("ProcessRuleValidator.expandedProcesses merges user and preset processes preserving case and order")
    func test_expanded_processes_preserves_case_and_deduplicates() throws {
        let rules = RoutingRules(
            routingMode: .rule,
            domains: [],
            geoRules: ["telegram_combo", "russia_pack"],
            processes: ["Python", "python", "  Telegram  "]
        )
        let expanded = try ProcessRuleValidator.expandedProcesses(for: rules)
        #expect(expanded == ["Python", "python", "Telegram", "Telegram Lite"])
    }

    // MARK: - RoutingRulesStore & validated()

    @Test("RoutingRulesStore returns default when missing, saves atomically with .bak, and recovers corrupted files")
    func test_routing_rules_store_atomic_save_backup_and_recovery() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mavlessok-routing-tests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let nestedURL = tempDir.appendingPathComponent("nested/config/routing.json")
        let bakURL = nestedURL.appendingPathExtension("bak")
        let store = RoutingRulesStore()

        // 1. Missing file returns default and does not create .bak
        let initial = store.load(from: nestedURL)
        #expect(initial == RoutingRules.default)
        #expect(!FileManager.default.fileExists(atPath: nestedURL.path))
        #expect(!FileManager.default.fileExists(atPath: bakURL.path))

        // 2. First save creates parent directories and writes pretty JSON without prior .bak
        let v1 = RoutingRules(
            routingMode: .rule,
            domains: ["HTTPS://WWW.YouTube.com/watch?v=1"],
            geoRules: ["Russia_Pack", "Telegram_Combo"],
            processes: ["  Python  "]
        )
        try store.save(v1, to: nestedURL)
        #expect(FileManager.default.fileExists(atPath: nestedURL.path))
        #expect(!FileManager.default.fileExists(atPath: bakURL.path))

        let savedTextV1 = try String(contentsOf: nestedURL, encoding: .utf8)
        #expect(savedTextV1.contains("\n")) // prettyPrinted
        #expect(!savedTextV1.contains("\\/")) // withoutEscapingSlashes
        let loadedV1 = store.load(from: nestedURL)
        #expect(
            loadedV1 == RoutingRules(
                routingMode: .rule,
                domains: ["youtube.com"],
                geoRules: ["russia_pack", "telegram_combo"],
                processes: ["Python"]
            )
        )

        // 3. Second save creates .bak containing v1 bytes and updates routing.json to v2
        let v1RawBytes = try Data(contentsOf: nestedURL)
        let v2 = RoutingRules(
            routingMode: .global,
            domains: ["example.com"],
            geoRules: ["discord_combo"],
            processes: ["Discord Helper (Renderer)"]
        )
        try store.save(v2, to: nestedURL)
        #expect(FileManager.default.fileExists(atPath: bakURL.path))
        #expect(try Data(contentsOf: bakURL) == v1RawBytes)
        #expect(store.load(from: nestedURL) == v2)

        // 4. Invalid rules fail save without disturbing existing routing.json or .bak
        let v2RawBytes = try Data(contentsOf: nestedURL)
        let invalidRules = RoutingRules(routingMode: .rule, domains: ["localhost"], geoRules: [], processes: [])
        #expect(throws: RoutingRuleError.self) {
            try store.save(invalidRules, to: nestedURL)
        }
        #expect(try Data(contentsOf: nestedURL) == v2RawBytes)
        #expect(try Data(contentsOf: bakURL) == v1RawBytes)

        // 5. Corrupted JSON on disk is copied to .bak (overwriting prior .bak) and load returns default
        let corruptedBytes = Data("{ not valid json".utf8)
        try corruptedBytes.write(to: nestedURL)
        let recoveredFromCorrupt = store.load(from: nestedURL)
        #expect(recoveredFromCorrupt == RoutingRules.default)
        #expect(try Data(contentsOf: bakURL) == corruptedBytes)

        // 6. Syntactically valid JSON failing validated() is also copied to .bak and returns default
        let invalidSemanticJSON = Data(
            #"{"routing_mode":"rule","domains":["youtube.com"],"geo_rules":["invalid_preset"],"processes":[]}"#.utf8
        )
        try invalidSemanticJSON.write(to: nestedURL)
        let recoveredFromInvalid = store.load(from: nestedURL)
        #expect(recoveredFromInvalid == RoutingRules.default)
        #expect(try Data(contentsOf: bakURL) == invalidSemanticJSON)
    }

    @Test("RoutingRulesStore preserves legacy JSON without routing_mode as global when valid")
    func test_routing_rules_store_legacy_global_fallback() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mavlessok-routing-legacy-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let fileURL = tempDir.appendingPathComponent("routing.json")
        let bakURL = fileURL.appendingPathExtension("bak")
        let legacyJSON = Data(#"{"domains":["YouTube.com"],"geo_rules":["russia_pack"],"processes":["Telegram"]}"#.utf8)
        try legacyJSON.write(to: fileURL)

        let store = RoutingRulesStore()
        let loaded = store.load(from: fileURL)
        #expect(
            loaded == RoutingRules(
                routingMode: .global,
                domains: ["youtube.com"],
                geoRules: ["russia_pack"],
                processes: ["Telegram"]
            )
        )
        #expect(!FileManager.default.fileExists(atPath: bakURL.path))
    }

    @Test("DomainNormalizer strips leading *. wildcard while preserving suffix rules")
    func test_domain_normalizer_wildcard_strip() throws {
        #expect(try DomainNormalizer.normalize("*.example.com") == "example.com")
        #expect(try DomainNormalizer.normalize("domain:*.YouTube.com/watch?v=1") == "youtube.com")
        #expect(try DomainNormalizer.normalize(".local") == ".local")

        #expect(throws: RoutingRuleError.domainMissingDot("local")) {
            _ = try DomainNormalizer.normalize("*.local")
        }
        #expect(throws: RoutingRuleError.invalidDomainCharacters("..example.com")) {
            _ = try DomainNormalizer.normalize("..example.com")
        }
    }
}
