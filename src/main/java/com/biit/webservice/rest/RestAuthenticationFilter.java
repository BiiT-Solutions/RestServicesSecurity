package com.biit.webservice.rest;

/*-
 * #%L
 * Rest Services Authorization and Authentication
 * %%
 * Copyright (C) 2022 - 2025 BiiT Sourcing Solutions S.L.
 * %%
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 * #L%
 */

import com.biit.logger.BiitCommonLogger;
import com.biit.usermanager.security.exceptions.AuthenticationRequired;
import com.biit.usermanager.security.exceptions.InvalidCredentialsException;
import com.biit.usermanager.security.exceptions.UserDoesNotExistException;
import com.biit.usermanager.security.exceptions.UserManagementException;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

public class RestAuthenticationFilter implements Filter {
    public static final String AUTHENTICATION_HEADER = "Authorization";
    public static final String AUTHORIZATION_INSTANCE = "AuthorizationInstance";

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain filter) throws IOException, ServletException {
        if (request instanceof HttpServletRequest) {

            //Options has no authentication.
            if (((HttpServletRequest) request).getMethod().equalsIgnoreCase("OPTIONS")) {
                if (response instanceof HttpServletResponse) {
                    BiitCommonLogger.debug(this.getClass(), "Ignoring received OPTIONS request.");
                    filter.doFilter(request, response);
                }
            }

            BiitCommonLogger.debug(this.getClass(), "Request from '" + request.getRemoteHost() + "/"
                    + request.getRemoteAddr() + "/" + request.getLocalAddr() + "' received.");
            HttpServletRequest httpServletRequest = (HttpServletRequest) request;
            String authCredentials = httpServletRequest.getHeader(AUTHENTICATION_HEADER);
            // Get the authorization instance from the request
            RestAuthorizationService authorizationService = (RestAuthorizationService) httpServletRequest.getAttribute(AUTHORIZATION_INSTANCE);
            boolean authenticationStatus;
            try {
                authenticationStatus = authorizationService.authorize(authCredentials);

                if (filter != null && authenticationStatus && response != null) {
                    filter.doFilter(request, response);
                } else {
                    if (response instanceof HttpServletResponse) {
                        HttpServletResponse httpServletResponse = (HttpServletResponse) response;
                        httpServletResponse.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                        BiitCommonLogger.warning(this.getClass(), "User unauthorized!");
                    }
                }
            } catch (UserManagementException | AuthenticationRequired | InvalidCredentialsException
                     | UserDoesNotExistException e) {
                BiitCommonLogger.errorMessageNotification(this.getClass(), e);
                if (response instanceof HttpServletResponse) {
                    String url = ((HttpServletRequest) request).getRequestURL().toString();
                    String query = ((HttpServletRequest) request).getQueryString();
                    BiitCommonLogger.severe(this.getClass(), "Authentication error when accessing to webservice '" + url
                            + (query != null && query.length() > 0 ? "?" : "") + "'. ");

                    HttpServletResponse httpServletResponse = (HttpServletResponse) response;
                    httpServletResponse.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                }
            }
        }
    }

    @Override
    public void init(FilterConfig filterConfig) throws ServletException {
        // Do Nothing
    }

    @Override
    public void destroy() {
        // Do Nothing
    }
}
