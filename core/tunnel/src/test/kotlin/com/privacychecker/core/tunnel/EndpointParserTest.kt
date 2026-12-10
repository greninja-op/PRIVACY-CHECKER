package com.privacychecker.core.tunnel

import com.privacychecker.core.model.IpFamily
import org.junit.Assert.*
import org.junit.Test

class EndpointParserTest {

    @Test
    fun `parses ipv4 and bracketed ipv6 endpoints accurately`() {
        val v4 = EndpointParser.parseHostPort("203.0.113.5:443")
        assertNotNull(v4)
        assertEquals("203.0.113.5", v4?.ip)
        assertEquals(443, v4?.port)
        assertEquals(IpFamily.IPV4, v4?.ipFamily)

        val v6 = EndpointParser.parseHostPort("[2001:db8::1]:8443")
        assertNotNull(v6)
        assertEquals("2001:db8::1", v6?.ip)
        assertEquals(8443, v6?.port)
        assertEquals(IpFamily.IPV6, v6?.ipFamily)

        val bareV6 = EndpointParser.parseHostPort("2606:4700:4700::1111")
        assertNotNull(bareV6)
        assertEquals("2606:4700:4700::1111", bareV6?.ip)
        assertEquals(0, bareV6?.port)
        assertEquals(IpFamily.IPV6, bareV6?.ipFamily)
    }

    @Test
    fun `extracts first non-unspecified ip and normalized domain from csv`() {
        assertEquals("93.184.216.34", EndpointParser.firstIpFromCsv("0.0.0.0, 93.184.216.34:443"))
        assertEquals("93.184.216.34", EndpointParser.firstIpFromCsv("cname.example.com., 93.184.216.34:443"))
        assertNull(EndpointParser.firstIpFromCsv("0.0.0.0, ::"))
        assertEquals("api.example.com", EndpointParser.firstDomainFromCsv("localhost, API.Example.COM."))
        assertNull(EndpointParser.firstDomainFromCsv(" , "))
        assertNull(EndpointParser.parseHostPort("   "))
        assertNull(EndpointParser.parseHostPort("[malformed"))
        assertNull(EndpointParser.parseHostPort("cname.example.com.:443"))
        assertFalse(EndpointParser.isValidIpLiteral("localhost"))
        assertFalse(EndpointParser.isValidIpLiteral("example.com"))
        assertFalse(EndpointParser.isValidIpLiteral("999.1.2.3"))
        assertTrue(EndpointParser.isValidIpLiteral("::1"))
        assertTrue(EndpointParser.isValidIpLiteral("::ffff:192.0.2.1"))
        assertTrue(EndpointParser.isValidIpLiteral("fe80::1%wlan0"))
    }
}
