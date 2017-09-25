package com.biit.webservice.rest;

import java.util.NoSuchElementException;
import java.util.StringTokenizer;

import org.glassfish.jersey.internal.util.Base64;

import com.biit.logger.BiitCommonLogger;
import com.biit.usermanager.entity.IUser;
import com.biit.usermanager.security.IAuthenticationService;
import com.biit.usermanager.security.exceptions.AuthenticationRequired;
import com.biit.usermanager.security.exceptions.InvalidCredentialsException;
import com.biit.usermanager.security.exceptions.UserManagementException;

public abstract class RestAuthorizationService {

	public Boolean authorizate(String authCredentials) {
		try {
			if (null == authCredentials) {
				return false;
			}
			// header value format will be "Basic encodedstring" for Basic
			final String encodedUserPassword = authCredentials.replaceFirst("Basic" + " ", "");
			String usernameAndPassword = Base64.decodeAsString(encodedUserPassword);
			try {
				final StringTokenizer tokenizer = new StringTokenizer(usernameAndPassword, ":");
				final String username = tokenizer.nextToken();
				final String password = tokenizer.nextToken();
				IUser<Long> user = simpleAuthentication(username, password);
				if (user != null) {
					return checkSpecificAuthorization(user);
				}
				BiitCommonLogger.severe(this.getClass(), "Authentication failed for user '" + user + "'.");
			} catch (NoSuchElementException nse) {
				BiitCommonLogger.severe(this.getClass(), "No user information found at '" + usernameAndPassword + "' at '" + encodedUserPassword + "'.");
			}
		} catch (Exception e) {
			BiitCommonLogger.errorMessageNotification(this.getClass(), e);
		}
		BiitCommonLogger.severe(this.getClass(), "Authentication failed.");
		return false;
	}

	private IUser<Long> simpleAuthentication(String user, String password) {
		try {
			return getAuthenticationService().authenticate(user, password);
		} catch (UserManagementException | AuthenticationRequired | InvalidCredentialsException e) {
			BiitCommonLogger.severe(this.getClass(), "Authentication error for user '" + user + "'.");
			BiitCommonLogger.errorMessageNotification(this.getClass(), e);
			return null;
		}
	}

	public abstract Boolean checkSpecificAuthorization(IUser<Long> user);

	public abstract IAuthenticationService<Long, Long> getAuthenticationService();
}
