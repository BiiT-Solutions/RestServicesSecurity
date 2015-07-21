package com.biit.webservice.rest;

import java.util.StringTokenizer;

import org.glassfish.jersey.internal.util.Base64;

import com.biit.liferay.security.AuthenticationService;
import com.biit.usermanager.entity.IUser;
import com.biit.usermanager.security.exceptions.UserManagementException;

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
		IUser<Long> user = liferaySimpleAuthentication(username, password);
		if (user != null) {
			return checkSpecificAuthorization(user);
		}
		return false;
	}

	private IUser<Long> liferaySimpleAuthentication(String user, String password) {
		try {
			return AuthenticationService.getInstance().authenticate(user, password);
		} catch (UserManagementException e) {
			return null;
		}
	}

	public abstract Boolean checkSpecificAuthorization(IUser<Long> user);
}
