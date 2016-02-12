package com.biit.webservice.rest;

import java.io.IOException;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import com.biit.logger.BiitCommonLogger;

public class RestAuthenticationFilter implements Filter {
	public static final String AUTHENTICATION_HEADER = "Authorization";
	public static final String AUTHORIZATION_INSTANCE = "AuthorizationInstance";

	@Override
	public void doFilter(ServletRequest request, ServletResponse response, FilterChain filter)
			throws IOException, ServletException {
		if (request instanceof HttpServletRequest) {
			HttpServletRequest httpServletRequest = (HttpServletRequest) request;
			String authCredentials = httpServletRequest.getHeader(AUTHENTICATION_HEADER);
			// Get the authorization instance from the request
			RestAuthorizationService authorizationService = (RestAuthorizationService) httpServletRequest
					.getAttribute(AUTHORIZATION_INSTANCE);
			boolean authenticationStatus = authorizationService.authorizate(authCredentials);

			if (filter != null && authenticationStatus && request != null && response != null) {
				filter.doFilter(request, response);
			} else {
				if (response instanceof HttpServletResponse) {
					HttpServletResponse httpServletResponse = (HttpServletResponse) response;
					httpServletResponse.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
					BiitCommonLogger.warning(this.getClass(), "User unauthorized!");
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
