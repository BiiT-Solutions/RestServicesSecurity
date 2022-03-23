package com.biit.webservice.rest;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.StringTokenizer;


import com.biit.usermanager.entity.IUser;
import com.biit.usermanager.security.IAuthenticationService;
import com.biit.usermanager.security.exceptions.AuthenticationRequired;
import com.biit.usermanager.security.exceptions.InvalidCredentialsException;
import com.biit.usermanager.security.exceptions.UserDoesNotExistException;
import com.biit.usermanager.security.exceptions.UserManagementException;

public abstract class RestAuthorizationService {

    public Boolean authorizate(String authCredentials) throws UserManagementException, AuthenticationRequired, InvalidCredentialsException,
            UserDoesNotExistException {
        if (null == authCredentials) {
            return false;
        }
        // header value format will be "Basic encodedstring" for Basic
        final String encodedUserPassword = authCredentials.replaceFirst("Basic" + " ", "");
        //String usernameAndPassword = Base64.decodeAsString(encodedUserPassword);
        String usernameAndPassword = new String(Base64.getDecoder().decode(encodedUserPassword), StandardCharsets.UTF_8);

        final StringTokenizer tokenizer = new StringTokenizer(usernameAndPassword, ":");
        final String username = tokenizer.nextToken();
        final String password = tokenizer.nextToken();
        return authorizate(username, password);
    }

    public Boolean authorizate(String username, String password) throws UserManagementException, AuthenticationRequired, InvalidCredentialsException,
            UserDoesNotExistException {
        IUser<Long> user = getAuthenticationService().authenticate(username, password);
        if (user != null) {
            return checkSpecificAuthorization(user);
        }
        return false;
    }

    public abstract Boolean checkSpecificAuthorization(IUser<Long> user);

    public abstract IAuthenticationService<Long, Long> getAuthenticationService();
}
