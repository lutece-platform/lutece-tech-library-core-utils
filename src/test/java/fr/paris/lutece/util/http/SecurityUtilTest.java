/*
 * Copyright (c) 2002-2022, City of Paris
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *  1. Redistributions of source code must retain the above copyright notice
 *     and the following disclaimer.
 *
 *  2. Redistributions in binary form must reproduce the above copyright notice
 *     and the following disclaimer in the documentation and/or other materials
 *     provided with the distribution.
 *
 *  3. Neither the name of 'Mairie de Paris' nor 'Lutece' nor the names of its
 *     contributors may be used to endorse or promote products derived from
 *     this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * License 1.0
 */
package fr.paris.lutece.util.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.Appender;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;
import org.junit.jupiter.api.Test;

import fr.paris.lutece.test.mocks.MockHttpServletRequest;

/**
 *
 */
public class SecurityUtilTest
{

    /**
     * Test of containsCleanParameters method, of class SecurityUtil.
     */
    @Test
    public void testContainsCleanParameters( )
    {
        System.out.println( "containsCleanParameters" );

        MockHttpServletRequest request = new MockHttpServletRequest( );
        request.setParameter( "param1", "AZ" );
        request.setParameter( "param2", "09" );
        request.setParameter( "param3", "az" );
        request.setParameter( "param4", "/" );

        assertTrue( SecurityUtil.containsCleanParameters( request ) );

        request.setParameter( "param4", "%" );
        assertTrue( SecurityUtil.containsCleanParameters( request ) );
        request.setParameter( "param4", ">" );
        assertFalse( SecurityUtil.containsCleanParameters( request ) );
        request.setParameter( "param4", "<" );
        assertFalse( SecurityUtil.containsCleanParameters( request ) );
        request.setParameter( "param4", "#" );
        assertFalse( SecurityUtil.containsCleanParameters( request ) );
        request.setParameter( "param4", "\"" );
        assertFalse( SecurityUtil.containsCleanParameters( request ) );
        request.setParameter( "param4", ";" );
        assertTrue( SecurityUtil.containsCleanParameters( request ) );
        request.setParameter( "param4", "&" );
        assertTrue( SecurityUtil.containsCleanParameters( request ) );
        request.setParameter( "param4", "[" );
        assertTrue( SecurityUtil.containsCleanParameters( request ) );
        request.setParameter( "param4", "]" );
        assertTrue( SecurityUtil.containsCleanParameters( request ) );
        request.setParameter( "param4", ";" );
        assertTrue( SecurityUtil.containsCleanParameters( request ) );
        request.setParameter( "param4", "{" );
        assertTrue( SecurityUtil.containsCleanParameters( request ) );
        request.setParameter( "param4", "}" );
        assertTrue( SecurityUtil.containsCleanParameters( request ) );
    }

    /**
     * Test of isRedirectUrlSafe method, of class SecurityUtil, to avoid open redirect
     */
    @Test
    public void testIsRedirectUrlSafe( )
    {
        System.out.println( "isRedirectUrlSafe" );

        MockHttpServletRequest request = new MockHttpServletRequest( );

        // Assert False
        String strUrl = "http://anothersite.com";
        request.setParameter( "url", strUrl );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ) );

        strUrl = "//anothersite.com";
        request.setParameter( "url", strUrl );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ) );

        strUrl = "file://my.txt";
        request.setParameter( "url", strUrl );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ) );

        strUrl = "javascript:alert('hello');";
        request.setParameter( "url", strUrl );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ) );

        strUrl = "opera-http://anothersite.com";
        request.setParameter( "url", strUrl );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ) );
        
        strUrl = "/\\\\redirect.ywh.at";
        request.setParameter( "url", strUrl );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ) );

        strUrl = "http://another.subdomain.mylutece.com";
        request.setParameter( "url", strUrl );
        String strUrlPatterns = "http://**.lutece.com,https://**.lutece.com";
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request, strUrlPatterns ) );
        
        
        // Assert True
        strUrl = null;
        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ) );

        strUrl = "";
        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ) );

        strUrl = "/jsp/site/Portal.jsp";
        request.setParameter( "url", strUrl );
        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ) );

        strUrl = "Another.jsp";
        request.setParameter( "url", strUrl );
        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ) );

        strUrl = "http://localhost/myapp/jsp/site/Portal.jsp";
        request.setParameter( "url", strUrl );
        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ) );

        strUrl = "http://another.subdomain.lutece.com";
        request.setParameter( "url", strUrl );
        strUrlPatterns = "http://**.lutece.com/**,https://**.lutece.com/**";
        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request, strUrlPatterns ) );

    }

    /**
     * Request of a site served at http://p30.example/lutece/
     *
     * @return the request
     */
    private static MockHttpServletRequest getSiteRequest( )
    {
        MockHttpServletRequest request = new MockHttpServletRequest( );
        request.setServerName( "p30.example" );
        request.setContextPath( "/lutece" );

        return request;
    }

    /**
     * Request of a site whose base URL writes the default port explicitly (https://p30.example:443/lutece/, e.g. lutece.base.url behind a proxy)
     *
     * @return the request
     */
    private static MockHttpServletRequest getSiteRequestWithExplicitDefaultPort( )
    {
        MockHttpServletRequest request = getSiteRequest( );
        request.getSession( true ).setAttribute( AppPathUtil.SESSION_BASE_URL, "https://p30.example:443/lutece/" );

        return request;
    }

    /**
     * LUT-36139: values a browser reads as an external URL must never be accepted as internal redirect URLs (upper-case schemes, backslashes, control
     * characters, leading white space, user information, other host or port).
     */
    @Test
    public void testIsInternalRedirectUrlSafeRefusesExternalUrls( )
    {
        MockHttpServletRequest request = getSiteRequest( );
        String [ ] unsafeUrls = {
                "HTTPS:evil.example", "Https:/evil.example", "HTTPS://evil.example", "hTtP://evil.example", "http:evil.example", "https:evil.example",
                "JAVASCRIPT:alert(1)", "JavaScript:alert(1)", "javascript:alert(1)", "data:text/html,<script>alert(1)</script>", "VBScript:x",
                "mailto:someone@evil.example", "evil:payload", "file://my.txt", "ftp://p30.example/lutece/",
                "\\/evil.example", "\\\\evil.example", "/\\evil.example", "/\\\\evil.example", "\\evil.example",
                "/\t/evil.example", "\t//evil.example", "/\n/evil.example", "/\r/evil.example", "java\tscript:alert(1)", "/\u0000/evil.example",
                "/\u007f/evil.example", "/\u0085/evil.example", "jsp/site/Portal.jsp?page=x\r\nSet-Cookie:a=b",
                " //evil.example", "  HTTPS:evil.example", " \\\\evil.example", " jsp/site/Portal.jsp?page=x", "\u00a0//evil.example", "\u3000jsp/site/Portal.jsp",
                "//evil.example", "///evil.example", "//evil.example/lutece/", "//p30.example/lutece/",
                "http://evil.example", "https://evil.example/lutece/jsp/site/Portal.jsp", "http://p30.example.evil.example/lutece/",
                "http://p30.example@evil.example/lutece/", "http://evil.example@p30.example/lutece/", "http://p30.example:8080/lutece/",
                "https://p30.example/lutece/", "http://p30.example:443/lutece/", "http://p30.example/other/jsp/site/Portal.jsp",
                "http://p30.example/lutece/../other/", "http://p30.example/lutece/\\@evil.example", "http://p30.example/lutece/x y",
                "http:///lutece/", "http://[::1/lutece/"
        };

        for ( String strUrl : unsafeUrls )
        {
            assertFalse( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ), "should be refused: " + strUrl );
            assertFalse( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request, "http://**.lutece.com/**" ), "should be refused: " + strUrl );
        }
    }

    /**
     * LUT-36139: internal URLs used by Lutece and its plugins stay accepted.
     */
    @Test
    public void testIsInternalRedirectUrlSafeAcceptsInternalUrls( )
    {
        MockHttpServletRequest request = getSiteRequest( );
        String [ ] safeUrls = {
                "jsp/site/Portal.jsp?page=x", "jsp/site/Portal.jsp?page=appointment&view=getMyAppointments", "/lutece/jsp/site/Portal.jsp?page=x",
                "/lutece/jsp/admin/AdminMenu.jsp", "jsp/admin/AdminMenu.jsp", "Portal.jsp", "Portal.jsp?page=x", "Another.jsp", "../jsp/site/Portal.jsp",
                "../x", "./Portal.jsp", "?page=x", "#anchor", "?heure=12:30", "jsp/site/Portal.jsp?page=x&time=12:30", "jsp/site/Portal.jsp?page=x#a:b",
                "jsp/admin/plugins/workflow/Comment.jsp?return_url=jsp%2Fadmin", "/lutece/servlet/plugins/oauth2/callback", "jsp/site/Portal.jsp?page=x ",
                "jsp/site/Portal.jsp?page=a%20b", "jsp/site/Portal.jsp?page=search&query=a%0Ab%5Cc%2F%2Fd",
                "jsp/site/Portal.jsp?page=x&back=http%3A%2F%2Fwww.lutece.com", "Portal.jsp?page=%C3%A9t%C3%A9",
                // absolute URLs of the application
                "http://p30.example/lutece/", "http://p30.example/lutece", "http://p30.example/lutece/jsp/site/Portal.jsp?page=x",
                "HTTP://P30.EXAMPLE/lutece/jsp/site/Portal.jsp", "http://p30.example:80/lutece/jsp/admin/AdminMenu.jsp",
                "http://p30.example/lutece/jsp/site/Portal.jsp?page=x#a", "http://p30.example/lutece/./jsp/../jsp/site/Portal.jsp"
        };

        for ( String strUrl : safeUrls )
        {
            assertTrue( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ), "should be accepted: " + strUrl );
        }
    }

    /**
     * LUT-36139: the AntPathMatcher patterns are applied to the parsed scheme, host, port and path: the fragment, the query string or the user information
     * cannot fake the host (https://evil.example#.lutece.com/ was accepted by https://**.lutece.com/**).
     */
    @Test
    public void testIsInternalRedirectUrlSafePatternsApplyToTheParsedHost( )
    {
        MockHttpServletRequest request = getSiteRequest( );
        String strPatterns = "https://**.lutece.com/**";

        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( "https://www.lutece.com/site/", request, strPatterns ) );
        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( "https://WWW.Lutece.com/site/page?x=1#y", request, strPatterns ) );
        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( "https://www.lutece.com:443/site/", request, strPatterns ) );

        String [ ] unsafeUrls = {
                "https://evil.example#.lutece.com/", "https://evil.example?.lutece.com/", "https://evil.example/#.lutece.com/",
                "https://evil.example/?x=.lutece.com/", "https://www.lutece.com@evil.example/", "https://evil.example\\@www.lutece.com/",
                "https://evil.example\\.lutece.com/", "HTTPS:www.lutece.com", "https://www.lutece.com.evil.example/", "http://www.lutece.com/",
                "https://www.lutece.com:8443/site/", "//www.lutece.com/site/"
        };

        for ( String strUrl : unsafeUrls )
        {
            assertFalse( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request, strPatterns ), "should be refused: " + strUrl );
        }
    }

    /**
     * LUT-36139: defense in depth for the callers that decode the URL after the check. A relative URL whose path, percent-decoded until it is stable (at
     * most 3 passes), is not a relative URL on the same host is refused (LUT-32692: %5C%2F%5C%2Fredirect.ywh.at), as an invalid percent sequence. A URL
     * nested in the query string is not decoded and stays accepted.
     */
    @Test
    public void testIsInternalRedirectUrlSafeDecodedPath( )
    {
        MockHttpServletRequest request = getSiteRequest( );
        String [ ] unsafeUrls = {
                // LUT-32692
                "%5C%2F%5C%2Fredirect.ywh.at%2Fjspaa%2Fsite%2FPortal.jsp", "%255C%252F%255C%252Fredirect.ywh.at", "%2F%2Fanothersite.com",
                "HtTpS%3A%2F%2Fanothersite.com",
                // decoded path
                "%2F%2Fevil.example", "%2f%2fevil.example", "/%2F/evil.example", "/%2fevil.example", "%5C%5Cevil.example", "/%5Cevil.example",
                "/%09/evil.example", "/%0A/evil.example", "jsp/%0D%0ASet-Cookie:a=b/x.jsp", "%20//evil.example", "HTTPS%3Aevil.example",
                "https%3A//evil.example", "javascript%3Aalert(1)", "%6Aavascript%3Aalert(1)",
                // multiple encoding: refused at each pass, still encoded after 3 passes
                "%252F%252Fevil.example", "%25252F%25252Fevil.example", "%2525252F%2525252Fevil.example", "%25252525252Fx.jsp",
                // invalid percent sequences: refused, never an error
                "%zz", "jsp/site/%zz/Portal.jsp", "Portal.jsp%", "Portal.jsp%2", "/lutece/%G0/x.jsp", "%2525"
        };

        for ( String strUrl : unsafeUrls )
        {
            assertFalse( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ), "should be refused: " + strUrl );
        }

        String [ ] safeUrls = {
                "/jsp/site/Portal.jsp?back=https%3A%2F%2Fsite", "/lutece/jsp/site/Portal.jsp?page=x&back=https%3A%2F%2Fsite%2Fjsp%2Fsite%2FPortal.jsp",
                "jsp/site/Portal.jsp?page=x#%2F%2Fevil", "jsp/site/Portal.jsp?q=%zz", "jsp/site/Portal.jsp?q=100%", "jsp/site/a+b/Portal.jsp",
                "+jsp/Portal.jsp", "jsp/site/caf%C3%A9.jsp", "jsp/site/a%20b.jsp", "jsp/site/a%2Fb.jsp", "%2541.jsp"
        };

        for ( String strUrl : safeUrls )
        {
            assertTrue( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ), "should be accepted: " + strUrl );
        }
    }

    /**
     * LUT-36139: the decoded value is only used for the check: the warning logs the original value (protected against log forging), never the decoded one
     * (URLDecoder turns '+' into a space).
     */
    @Test
    public void testIsInternalRedirectUrlSafeLogsTheOriginalValue( )
    {
        MockHttpServletRequest request = getSiteRequest( );
        String strUrl = "%2F%2F+evil.example";
        List<String> listMessages = new CopyOnWriteArrayList<>( );
        org.apache.logging.log4j.core.Logger logger = (org.apache.logging.log4j.core.Logger) LogManager.getLogger( "lutece.security.http" );
        Appender appender = new AbstractAppender( "LUT-36139", null, null, true, Property.EMPTY_ARRAY )
        {
            @Override
            public void append( LogEvent event )
            {
                listMessages.add( event.getMessage( ).getFormattedMessage( ) );
            }
        };
        Level previousLevel = logger.getLevel( );
        appender.start( );
        logger.addAppender( appender );
        logger.setLevel( Level.WARN );

        try
        {
            assertFalse( SecurityUtil.isInternalRedirectUrlSafe( strUrl, request ) );
        }
        finally
        {
            logger.removeAppender( appender );
            logger.setLevel( previousLevel );
            appender.stop( );
        }

        assertTrue( listMessages.stream( ).anyMatch( strMessage -> strMessage.contains( strUrl ) ), "the original value is logged" );
        assertFalse( listMessages.stream( ).anyMatch( strMessage -> strMessage.contains( "// evil" ) || strMessage.contains( "//+evil" ) ),
                "the decoded value is never logged" );
    }

    /**
     * LUT-36139: return URL check of module-workflow-upload (UploadJspBean.getSafeReturnUrl): the URL of the browser, written without port, is checked
     * first, then the same URL with the default port of its scheme written explicitly. Both are accepted when the base URL writes the default port.
     */
    @Test
    public void testIsInternalRedirectUrlSafeWithTheDefaultPort( )
    {
        MockHttpServletRequest request = getSiteRequestWithExplicitDefaultPort( );

        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( "https://p30.example/lutece/jsp/admin/AdminMenu.jsp", request ) );
        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( "https://p30.example:443/lutece/jsp/admin/AdminMenu.jsp", request ) );
        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( "https://P30.example:443/lutece/jsp/admin/plugins/workflow/x.jsp?id=1&return_url=a", request ) );
        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( "jsp/admin/AdminMenu.jsp", request ) );

        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( "https://p30.example:8443/lutece/jsp/admin/AdminMenu.jsp", request ) );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( "http://p30.example/lutece/jsp/admin/AdminMenu.jsp", request ) );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( "http://p30.example:443/lutece/jsp/admin/AdminMenu.jsp", request ) );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( "https://evil.example:443/lutece/jsp/admin/AdminMenu.jsp", request ) );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( "https://p30.example@evil.example:443/lutece/", request ) );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( "https://evil.example@p30.example:443/lutece/", request ) );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( "HTTPS:p30.example:443/lutece/", request ) );
    }

    /**
     * Test that logForgingProtect neutralizes a lone carriage return and other control characters, which could
     * otherwise forge or rewrite a log line.
     */
    @Test
    public void testLogForgingProtect( )
    {
        String strResult = SecurityUtil.logForgingProtect( "normal\rFORGED\u001b[31mx\u0008y" );
        assertFalse( strResult.contains( "\r" ), "a lone CR must not pass through" );
        assertFalse( strResult.contains( "\u001b" ), "an ANSI escape must not pass through" );
        assertFalse( strResult.contains( "\u0008" ), "a backspace must not pass through" );
        assertTrue( strResult.contains( "\n** FORGED" ), "a forged line must be prefixed" );
    }

    private static MockHttpServletRequest requestFrom( String strRemoteAddress, String strForwardedFor )
    {
        MockHttpServletRequest request = new MockHttpServletRequest( )
        {
            @Override
            public String getRemoteAddr( )
            {
                return strRemoteAddress;
            }
        };
        if ( strForwardedFor != null )
        {
            request.addHeader( "X-Forwarded-For", strForwardedFor );
        }
        return request;
    }

    /**
     * No trusted proxy configured: a forged X-Forwarded-For header is ignored, the client address is the address the request comes from
     */
    @Test
    public void testGetRealIpWithoutTrustedProxiesIgnoresTheHeader( )
    {
        assertEquals( "203.0.113.9", SecurityUtil.getRealIp( requestFrom( "203.0.113.9", "1.2.3.4" ) ) );
        assertEquals( "203.0.113.9", SecurityUtil.getRealIp( requestFrom( "203.0.113.9", "1.2.3.4" ), "" ) );
        assertEquals( "203.0.113.9", SecurityUtil.getRealIp( requestFrom( "203.0.113.9", "1.2.3.4, 10.0.0.2" ), null ) );
        assertEquals( "203.0.113.9", SecurityUtil.getRealIp( requestFrom( "203.0.113.9", null ), null ) );
    }

    /**
     * Request from a trusted proxy: the right-most address of the header that is not a trusted proxy
     */
    @Test
    public void testGetRealIpFromTrustedProxy( )
    {
        String strTrusted = "10.0.0.0/8, 192.168.1.10, fd00::/8";

        // the client forged "6.6.6.6", the first proxy appended the real client address
        assertEquals( "198.51.100.7", SecurityUtil.getRealIp( requestFrom( "10.1.2.3", "6.6.6.6, 198.51.100.7, 192.168.1.10" ), strTrusted ) );
        assertEquals( "198.51.100.7", SecurityUtil.getRealIp( requestFrom( "192.168.1.10", "198.51.100.7" ), strTrusted ) );
        // IPv6 proxy and client
        assertEquals( "2001:db8::1", SecurityUtil.getRealIp( requestFrom( "fd12::5", "2001:db8::1" ), strTrusted ) );
        // no header: the proxy itself
        assertEquals( "10.1.2.3", SecurityUtil.getRealIp( requestFrom( "10.1.2.3", null ), strTrusted ) );
    }

    /**
     * Request from an address that is not a trusted proxy: its own address, the header is ignored
     */
    @Test
    public void testGetRealIpFromUntrustedSender( )
    {
        String strTrusted = "10.0.0.0/8";

        assertEquals( "203.0.113.9", SecurityUtil.getRealIp( requestFrom( "203.0.113.9", "1.2.3.4" ), strTrusted ) );
        assertEquals( "11.0.0.1", SecurityUtil.getRealIp( requestFrom( "11.0.0.1", "10.0.0.5" ), strTrusted ) );
    }

    /**
     * A header made only of trusted proxies: the left-most one
     */
    @Test
    public void testGetRealIpHeaderOfTrustedProxiesOnly( )
    {
        assertEquals( "10.0.0.5", SecurityUtil.getRealIp( requestFrom( "10.1.2.3", "10.0.0.5, 10.0.0.6" ), "10.0.0.0/8" ) );
    }
}
