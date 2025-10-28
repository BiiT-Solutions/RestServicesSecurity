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

    public Boolean authorize(String authCredentials) throws UserManagementException, AuthenticationRequired, InvalidCredentialsException,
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
        return authorize(username, password);
    }

    public Boolean authorize(String username, String password) throws UserManagementException, AuthenticationRequired, InvalidCredentialsException,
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
