package com.biit.webservice.rest;

import java.util.StringTokenizer;

import org.glassfish.jersey.internal.util.Base64;

import com.biit.liferay.access.exceptions.NotConnectedToWebServiceException;
import com.biit.liferay.security.AuthenticationService;
import com.biit.liferay.security.exceptions.InvalidCredentialsException;
import com.liferay.portal.model.User;

public abstract class RestAuthorizationService {

	public Boolean authorizate(String authCredentials) {
		if (null == authCredentials)
			return false;
		// header value format will be "Basic encodedstring" for Basic
		final String encodedUserPassword = authCredentials.replaceFirst("Basic" + " ", "");
		String usernameAndPassword = Base64.decodeAsString(encodedUserPassword);
		final StringTokenizer tokenizer = new StringTokenizer(usernameAndPassword, ":");
		final String username = tokenizer.nextToken();
		final String password = tokenizer.nextToken();
		User user = liferaySimpleAuthentication(username, password);
		if (user != null) {
			return checkSpecificAuthorization(user);
		}
		return false;
	}

	private User liferaySimpleAuthentication(String user, String password) {
		try {
			
			System.out.println("SERIVICE USER: " + user);
			System.out.println("SERIVICE PASSWORD: " + password);
			
			return AuthenticationService.getInstance().authenticate(user, password);
		} catch (InvalidCredentialsException | NotConnectedToWebServiceException e) {
			return null;
		}
	}

	public abstract Boolean checkSpecificAuthorization(User user);
}
