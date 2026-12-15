import Foundation
import MavlessokCore
import Testing

@Suite("SystemNetworkParsers")
struct SystemNetworkParsersTests {
    @Test("computes TUN MTU with overhead and bounds")
    func computesTunMTUWithOverheadAndBounds() {
        #expect(SystemNetworkParsers.computeTunMTU(physicalMTU: 1500) == 1400)
        #expect(SystemNetworkParsers.computeTunMTU(physicalMTU: 1492) == 1392)
        #expect(SystemNetworkParsers.computeTunMTU(physicalMTU: 1480) == 1380)
        #expect(SystemNetworkParsers.computeTunMTU(physicalMTU: 1400) == 1300)
        #expect(SystemNetworkParsers.computeTunMTU(physicalMTU: 1300) == 1280)
        #expect(SystemNetworkParsers.computeTunMTU(physicalMTU: 1280) == 1280)
        #expect(SystemNetworkParsers.computeTunMTU(physicalMTU: 1520) == 1420)
        #expect(SystemNetworkParsers.computeTunMTU(physicalMTU: 9000) == 1420)
        #expect(SystemNetworkParsers.computeTunMTU(physicalMTU: 1279) == 1400)
        #expect(SystemNetworkParsers.computeTunMTU(physicalMTU: 0) == 1400)
        #expect(SystemNetworkParsers.computeTunMTU(physicalMTU: -100) == 1400)
        #expect(SystemNetworkParsers.computeTunMTU(physicalMTU: nil) == 1400)
    }

    @Test("parses route -n get default interface name")
    func parsesRouteGetDefault() {
        let physicalOutput = """
           route to: default\r
        destination: default\r
               mask: default\r
            gateway: 192.168.1.1\r
          interface: en0\r
              flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\r
         recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire\r
               0         0         0         0         0         0      1500         0 \r
        """
        #expect(SystemNetworkParsers.parseRouteGetDefault(physicalOutput) == "en0")

        let utunOutput = """
           route to: default
        destination: default
               mask: default
            gateway: link#24
          interface: utun99
              flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
        """
        #expect(SystemNetworkParsers.parseRouteGetDefault(utunOutput) == nil)
        #expect(SystemNetworkParsers.parseRouteGetDefault(utunOutput, ignoreUtun: false) == "utun99")

        let errorOutput = "route: writing to routing socket: not in table\n"
        #expect(SystemNetworkParsers.parseRouteGetDefault(errorOutput) == nil)
        #expect(SystemNetworkParsers.parseRouteGetDefault("  interface:   \n") == nil)
        #expect(SystemNetworkParsers.parseRouteGetDefault("") == nil)
    }

    @Test("parses netstat -rn -f inet primary physical interface while skipping utun")
    func parsesNetstatPrimaryPhysicalInterface() {
        let withActiveUtun = """
        Routing tables

        Internet:
        Destination        Gateway            Flags               Netif Expire
        default            link#24            UCSg              utun99       
        default            192.168.1.1        UGScg                 en0       
        127                127.0.0.1          UCS                   lo0       
        192.168.1          link#11            UCS                   en0      !
        """
        #expect(
            SystemNetworkParsers.parseNetstatPrimaryPhysicalInterface(
                withActiveUtun,
                excludingUtun: "utun99"
            ) == "en0"
        )
        #expect(SystemNetworkParsers.parseNetstatPrimaryPhysicalInterface(withActiveUtun) == "en0")

        let withExpireAndMultipleUtuns = """
        Routing tables

        Internet:
        Destination        Gateway            Flags               Netif Expire
        default            link#20            UCSg               utun0       
        default            link#24            UCSg              utun99       
        default            10.0.0.1           UGScIg                en5   1198
        """
        #expect(
            SystemNetworkParsers.parseNetstatPrimaryPhysicalInterface(
                withExpireAndMultipleUtuns,
                excludingUtun: "utun99"
            ) == "en5"
        )
        #expect(
            SystemNetworkParsers.parseNetstatPrimaryPhysicalInterface(
                withExpireAndMultipleUtuns,
                excludingUtun: "en5"
            ) == nil
        )

        let onlyUtunAndNoDefault = """
        Routing tables

        Internet:
        Destination        Gateway            Flags               Netif Expire
        default            link#24            UCSg              utun99       
        127.0.0.1          127.0.0.1          UH                    lo0       
        """
        #expect(SystemNetworkParsers.parseNetstatPrimaryPhysicalInterface(onlyUtunAndNoDefault) == nil)

        let withInternet6Section = """
        Routing tables

        Internet:
        Destination        Gateway            Flags               Netif Expire
        127.0.0.1          127.0.0.1          UH                    lo0       

        Internet6:
        Destination                             Gateway                         Flags         Netif Expire
        default                                 fe80::1%en0                     UGc             en0       
        """
        #expect(SystemNetworkParsers.parseNetstatPrimaryPhysicalInterface(withInternet6Section) == nil)
    }

    @Test("parses ifconfig interface MTU and primary IPv4")
    func parsesIfconfigInterface() {
        let en0Output = """
        en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> options=6460<TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM> mtu 1500
        \tether aa:bb:cc:dd:ee:ff
        \tinet6 fe80::1234:5678:9abc:def0%en0 prefixlen 64 secured scopeid 0xb 
        \tinet 192.168.1.107 netmask 0xffffff00 broadcast 192.168.1.255
        \tinet 192.168.1.210 netmask 0xffffff00 broadcast 192.168.1.255
        \tnd6 options=201<PERFORMNUD,DAD>
        \tmedia: autoselect
        \tstatus: active
        """
        let parsed = SystemNetworkParsers.parseIfconfigInterface(en0Output)
        #expect(parsed.mtu == 1500)
        #expect(parsed.ipv4 == "192.168.1.107")

        let ipv6OnlyOutput = """
        en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1492
        \tinet6 fe80::1%en5 prefixlen 64 scopeid 0xc
        \tstatus: active
        """
        let parsedIPv6Only = SystemNetworkParsers.parseIfconfigInterface(ipv6OnlyOutput)
        #expect(parsedIPv6Only.mtu == 1492)
        #expect(parsedIPv6Only.ipv4 == nil)

        let missingOutput = "ifconfig: interface en99 does not exist\n"
        let parsedMissing = SystemNetworkParsers.parseIfconfigInterface(missingOutput)
        #expect(parsedMissing.mtu == nil)
        #expect(parsedMissing.ipv4 == nil)
    }

    @Test("picks lowest free utun name in range")
    func picksFreeUtunName() {
        #expect(SystemNetworkParsers.pickFreeUtunName(existingInterfaces: []) == "utun99")
        #expect(
            SystemNetworkParsers.pickFreeUtunName(
                existingInterfaces: ["lo0", "en0", "utun0", "utun1", "utun99", "utun100"]
            ) == "utun101"
        )
        #expect(
            SystemNetworkParsers.pickFreeUtunName(
                existingInterfaces: ["utun99", "utun101"]
            ) == "utun100"
        )

        let fullRange = (99...199).map { "utun\($0)" }
        #expect(SystemNetworkParsers.pickFreeUtunName(existingInterfaces: fullRange) == nil)
        #expect(
            SystemNetworkParsers.pickFreeUtunName(
                existingInterfaces: ["utun20", "utun21"],
                range: 20...22
            ) == "utun22"
        )
        #expect(
            SystemNetworkParsers.pickFreeUtunName(
                existingInterfaces: ["utun20", "utun21", "utun22"],
                range: 20...22
            ) == nil
        )

        let ifconfigList = "lo0 gif0 stf0 anpi1 anpi0 en0 bridge0 awdl0 llw0 utun0 utun1 utun99\n"
        #expect(SystemNetworkParsers.pickFreeUtunName(ifconfigListOutput: ifconfigList) == "utun100")
    }

    @Test("parses networksetup service order skipping disabled and empty-device services")
    func parsesNetworkServiceOrder() {
        let output = """
        An asterisk (*) denotes that a network service is disabled.
        (1) Thunderbolt Bridge
        (Hardware Port: Thunderbolt Bridge, Device: bridge0)

        (2) Wi-Fi
        (Hardware Port: Wi-Fi, Device: en0)

        (*) USB 10/100/1000 LAN
        (Hardware Port: USB 10/100/1000 LAN, Device: en7)

        (3) Karing (system)
        (Hardware Port: com.nebula.karing, Device: )

        (4) Thunderbolt, Slot 1 (Dock)
        (Hardware Port: Thunderbolt Ethernet, Slot 1, Device: en4)

        (5) iPhone USB
        (Hardware Port: iPhone USB, Device: en5)
        """
        let map = SystemNetworkParsers.parseNetworkServiceOrder(output)
        #expect(map == [
            "bridge0": "Thunderbolt Bridge",
            "en0": "Wi-Fi",
            "en4": "Thunderbolt, Slot 1 (Dock)",
            "en5": "iPhone USB"
        ])
        #expect(SystemNetworkParsers.parseNetworkServiceOrder("") == [:])
    }

    @Test("parses networksetup DNS servers handling DHCP notice and non-IP noise")
    func parsesNetworksetupDNSServers() {
        #expect(
            SystemNetworkParsers.parseNetworksetupDNSServers(
                "There aren't any DNS Servers set on Wi-Fi.\n"
            ) == []
        )
        #expect(
            SystemNetworkParsers.parseNetworksetupDNSServers(
                "there aren't any dns servers set on USB 10/100/1000 LAN."
            ) == []
        )
        #expect(
            SystemNetworkParsers.parseNetworksetupDNSServers(
                "  1.1.1.1 \n\n 8.8.8.8\r\n2606:4700:4700::1111\n"
            ) == ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"]
        )
        #expect(
            SystemNetworkParsers.parseNetworksetupDNSServers(
                "** Error: The parameters were not valid.\nWi-Fi is not a recognized network service."
            ) == []
        )
    }

    @Test("parses BSD ping output in milliseconds with ceiling rounding and minimum 1 ms")
    func parsesBSDPingMillis() {
        let normalPing = """
        PING 1.1.1.1 (1.1.1.1): 56 data bytes
        64 bytes from 1.1.1.1: icmp_seq=0 ttl=57 time=14.321 ms

        --- 1.1.1.1 ping statistics ---
        1 packets transmitted, 1 packets received, 0.0% packet loss
        round-trip min/avg/max/stddev = 14.321/14.321/14.321/0.000 ms
        """
        #expect(SystemNetworkParsers.parseBSDPingMillis(normalPing) == 15)

        let subMsPing = """
        PING 127.0.0.1 (127.0.0.1): 56 data bytes
        64 bytes from 127.0.0.1: icmp_seq=0 ttl=64 time=0.412 ms
        """
        #expect(SystemNetworkParsers.parseBSDPingMillis(subMsPing) == 1)

        let zeroMsPing = "64 bytes from 127.0.0.1: icmp_seq=0 ttl=64 time=0.000 ms\n"
        #expect(SystemNetworkParsers.parseBSDPingMillis(zeroMsPing) == 1)

        let exactIntPing = "64 bytes from 1.1.1.1: icmp_seq=0 ttl=57 time=14.0 ms\n"
        #expect(SystemNetworkParsers.parseBSDPingMillis(exactIntPing) == 14)

        let timeoutPing = """
        PING 198.51.100.1 (198.51.100.1): 56 data bytes
        Request timeout for icmp_seq 0

        --- 198.51.100.1 ping statistics ---
        1 packets transmitted, 0 packets received, 100.0% packet loss
        """
        #expect(SystemNetworkParsers.parseBSDPingMillis(timeoutPing) == nil)
        #expect(SystemNetworkParsers.parseBSDPingMillis("") == nil)

        // Exact Double(Int.max) == 2^63 boundary and giant numbers must return nil instead of trapping.
        #expect(SystemNetworkParsers.parseBSDPingMillis("time=9223372036854775808 ms") == nil)
        #expect(SystemNetworkParsers.parseBSDPingMillis("time=9223372036854775807.5 ms") == nil)
        #expect(SystemNetworkParsers.parseBSDPingMillis("time=999999999999999999999999 ms") == nil)
    }

    @Test("parses only valid external IPv4 and IPv6 addresses rejecting HTML and garbage")
    func parsesOnlyValidExternalIPs() {
        #expect(SystemNetworkParsers.parseExternalIP("203.0.113.42\n") == "203.0.113.42")
        #expect(SystemNetworkParsers.parseExternalIP("  2606:4700:4700::1111 \r\n") == "2606:4700:4700::1111")
        #expect(SystemNetworkParsers.parseExternalIP("<!DOCTYPE html><html><body>502</body></html>") == nil)
        #expect(SystemNetworkParsers.parseExternalIP("") == nil)
        #expect(SystemNetworkParsers.parseExternalIP("   \n\t  ") == nil)
        #expect(SystemNetworkParsers.parseExternalIP("[203.0.113.42]") == nil)
        #expect(SystemNetworkParsers.parseExternalIP("203.0.113.42 extra") == nil)
        #expect(SystemNetworkParsers.parseExternalIP("203.0.113.42\0extra") == nil)
        #expect(SystemNetworkParsers.parseExternalIP(String(repeating: "1", count: 65)) == nil)
    }
}
