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

import org.junit.jupiter.api.Test;

import fr.paris.lutece.test.mocks.MockHttpServletRequest;

/**
 * The base url built from the request does not write the default port of its scheme, as lutece-core does
 * (AppPathService): an internal url built by the core must be recognized by SecurityUtil.isInternalRedirectUrlSafe.
 */
public class AppPathUtilTest
{
    private static MockHttpServletRequest getRequest( String strScheme, int nPort )
    {
        MockHttpServletRequest request = new MockHttpServletRequest( )
        {
            @Override
            public String getScheme( )
            {
                return strScheme;
            }

            @Override
            public int getServerPort( )
            {
                return nPort;
            }
        };
        request.setServerName( "p30.example" );
        request.setContextPath( "/lutece" );

        return request;
    }

    @Test
    public void testGetBaseUrlOmitsTheDefaultPortOfTheScheme( )
    {
        assertEquals( "http://p30.example/lutece/", AppPathUtil.getBaseUrl( getRequest( "http", 80 ) ) );
        assertEquals( "https://p30.example/lutece/", AppPathUtil.getBaseUrl( getRequest( "https", 443 ) ) );
    }

    @Test
    public void testGetBaseUrlWritesAnyOtherPort( )
    {
        assertEquals( "http://p30.example:8080/lutece/", AppPathUtil.getBaseUrl( getRequest( "http", 8080 ) ) );
        assertEquals( "https://p30.example:8443/lutece/", AppPathUtil.getBaseUrl( getRequest( "https", 8443 ) ) );
        // the default port of the other scheme is not a default port
        assertEquals( "https://p30.example:80/lutece/", AppPathUtil.getBaseUrl( getRequest( "https", 80 ) ) );
        assertEquals( "http://p30.example:443/lutece/", AppPathUtil.getBaseUrl( getRequest( "http", 443 ) ) );
    }

    @Test
    public void testInternalUrlWithoutPortIsSafeInHttpsOnTheDefaultPort( )
    {
        MockHttpServletRequest request = getRequest( "https", 443 );

        assertTrue( SecurityUtil.isInternalRedirectUrlSafe( "https://p30.example/lutece/jsp/admin/AdminMenu.jsp", request ) );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( "https://p30.example:8443/lutece/jsp/admin/AdminMenu.jsp", request ) );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( "http://p30.example/lutece/jsp/admin/AdminMenu.jsp", request ) );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( "https://p30.example/other/jsp/admin/AdminMenu.jsp", request ) );
        assertFalse( SecurityUtil.isInternalRedirectUrlSafe( "https://evil.example/lutece/jsp/admin/AdminMenu.jsp", request ) );
    }
}
